// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file rsync_daemon_view.go
 * @brief Built-in Pure-Go Rsync Daemon Server (`pkg/rsync.Server`, `@RSYNCD: 27.0`, optional native `rsync --daemon` acceleration)
 *        with read/write module ACL, MD4 `AUTHREQD` challenge-response authentication, 1-click VFS Filer mounting,
 *        Toolkit service card, and Transfer & Sync Center Server Studio pane.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
	"myterm/pkg/rsync"
	"myterm/pkg/vault"
)

// RsyncDaemonUIState holds reactive configuration and telemetry for myterm's built-in Rsync Server.
type RsyncDaemonUIState struct {
	BindAddr        *ui.Signal[string]
	BindHost        *ui.Signal[string] // "0.0.0.0", "127.0.0.1", detected LAN IP, or "custom"
	BindHostLabel   *ui.Signal[string] // Persistent label signal bound to the NIC Select dropdown
	CustomBindIP    *ui.Signal[string]
	BindPort        *ui.Signal[string]
	AvailableNICs   *ui.Signal[[]mydesk.NetworkInterfaceOption]
	ModuleName      *ui.Signal[string]
	RootDir         *ui.Signal[string]
	Writable        *ui.Signal[bool]
	AuthUser        *ui.Signal[string]
	AuthPass        *ui.Signal[string]
	PreferNativeBin *ui.Signal[bool]

	Running    *ui.Signal[bool]
	ShareURL   *ui.Signal[string]
	StatsBadge *ui.Signal[string]
	ErrorText  *ui.Signal[string]
	RecentLogs *ui.Signal[[]string]

	mu       sync.Mutex
	srv      *rsync.Server
	txBytes  atomic.Uint64
	rxBytes  atomic.Uint64
	usingBin   bool
	nicsProbed sync.Once
}

// NewRsyncDaemonUIState creates default state for the built-in Rsync Server.
func NewRsyncDaemonUIState(defaultDir string) *RsyncDaemonUIState {
	if strings.TrimSpace(defaultDir) == "" {
		defaultDir, _ = os.Getwd()
	}
	return &RsyncDaemonUIState{
		BindAddr:        ui.NewSignal("0.0.0.0:8873"),
		BindHost:        ui.NewSignal("0.0.0.0"),
		BindHostLabel:   ui.NewSignal(""),
		CustomBindIP:    ui.NewSignal(""),
		BindPort:        ui.NewSignal("8873"),
		AvailableNICs:   ui.NewSignalFunc(mydesk.DefaultBootstrapNetworkInterfaces(), nil),
		ModuleName:      ui.NewSignal("share"),
		RootDir:         ui.NewSignal(defaultDir),
		Writable:        ui.NewSignal(true),
		AuthUser:        ui.NewSignal(""),
		AuthPass:        ui.NewSignal(""),
		PreferNativeBin: ui.NewSignal(false),
		Running:         ui.NewSignal(false),
		ShareURL:        ui.NewSignal(""),
		StatsBadge:      ui.NewSignal(""),
		ErrorText:       ui.NewSignal(""),
		RecentLogs:      ui.NewSignalFunc([]string{}, nil),
	}
}

// EnsureRsyncDaemonNICsProbed populates local network interfaces once when the Rsync Daemon UI is opened.
func (a *AppState) EnsureRsyncDaemonNICsProbed() {
	if a == nil || a.RsyncDaemonUI == nil {
		return
	}
	a.RsyncDaemonUI.nicsProbed.Do(func() {
		a.RefreshRsyncDaemonNICs()
	})
}

// RefreshRsyncDaemonNICs refreshes the bindable network interface list for the Toolkit Rsync Daemon card.
func (a *AppState) RefreshRsyncDaemonNICs() {
	if a == nil || a.RsyncDaemonUI == nil {
		return
	}
	a.RsyncDaemonUI.AvailableNICs.Set(mydesk.ListBindableNetworkInterfaces())
}

// ToStoredRsyncDaemonConfig serializes the Toolkit Rsync Daemon settings into the encrypted vault payload.
func (u *RsyncDaemonUIState) ToStoredRsyncDaemonConfig() *vault.StoredRsyncDaemonConfig {
	if u == nil {
		return nil
	}
	return &vault.StoredRsyncDaemonConfig{
		BindHost:     strings.TrimSpace(u.BindHost.Peek()),
		CustomBindIP: strings.TrimSpace(u.CustomBindIP.Peek()),
		BindPort:     strings.TrimSpace(u.BindPort.Peek()),
		ModuleName:   strings.TrimSpace(u.ModuleName.Peek()),
		RootDir:      strings.TrimSpace(u.RootDir.Peek()),
		AuthUser:     strings.TrimSpace(u.AuthUser.Peek()),
		AuthPass:     u.AuthPass.Peek(),
		Writable:     u.Writable.Peek(),
		UseNative:    u.PreferNativeBin.Peek(),
	}
}

// ApplyStoredRsyncDaemonConfig restores persisted Toolkit Rsync Daemon settings from the vault payload.
func (u *RsyncDaemonUIState) ApplyStoredRsyncDaemonConfig(cfg *vault.StoredRsyncDaemonConfig) {
	if u == nil || cfg == nil {
		return
	}
	if h := strings.TrimSpace(cfg.BindHost); h != "" {
		u.BindHost.Set(h)
	}
	u.CustomBindIP.Set(strings.TrimSpace(cfg.CustomBindIP))
	if p := strings.TrimSpace(cfg.BindPort); p != "" {
		u.BindPort.Set(p)
	}
	if m := strings.TrimSpace(cfg.ModuleName); m != "" {
		u.ModuleName.Set(m)
	}
	if d := strings.TrimSpace(cfg.RootDir); d != "" {
		u.RootDir.Set(d)
	}
	u.AuthUser.Set(strings.TrimSpace(cfg.AuthUser))
	u.AuthPass.Set(cfg.AuthPass)
	u.Writable.Set(cfg.Writable)
	u.PreferNativeBin.Set(cfg.UseNative)
	u.syncBindAddrFromParts()
}

func (u *RsyncDaemonUIState) effectiveBindHost() string {
	h := strings.TrimSpace(u.BindHost.Peek())
	if h == "custom" {
		cip := strings.TrimSpace(u.CustomBindIP.Peek())
		if cip != "" {
			return cip
		}
		return "0.0.0.0"
	}
	if h == "" {
		return "0.0.0.0"
	}
	return h
}

func (u *RsyncDaemonUIState) effectiveBindPort() string {
	p := strings.TrimSpace(u.BindPort.Peek())
	if p == "" {
		return "8873"
	}
	return p
}

func (u *RsyncDaemonUIState) syncBindAddrFromParts() string {
	addr := net.JoinHostPort(u.effectiveBindHost(), u.effectiveBindPort())
	u.BindAddr.Set(addr)
	return addr
}

// OpenRsyncDaemonInToolkit reveals the right-dock Toolkit and expands the built-in Rsync Server card.
func (a *AppState) OpenRsyncDaemonInToolkit() {
	if a == nil {
		return
	}
	a.RightDockOpen.Set(true)
	a.RevealPanel(PanelTunnels)
	a.SetToolkitSectionExpanded("rsync_daemon", true)
}

// ApplyRsyncDaemonBindLive hot-rebinds the running Rsync daemon without requiring manual stop/start.
func (a *AppState) ApplyRsyncDaemonBindLive() {
	if a == nil || a.RsyncDaemonUI == nil {
		return
	}
	u := a.RsyncDaemonUI
	u.syncBindAddrFromParts()
	a.SaveVault()
	if a.IsRsyncDaemonRunning() {
		_, _ = a.StartRsyncDaemonServer()
	}
}

// IsRsyncDaemonRunning reports whether the built-in Rsync Server is currently listening.
func (a *AppState) IsRsyncDaemonRunning() bool {
	if a == nil || a.RsyncDaemonUI == nil {
		return false
	}
	u := a.RsyncDaemonUI
	u.mu.Lock()
	srv := u.srv
	u.mu.Unlock()
	return srv != nil && u.Running.Peek()
}

// RsyncDaemonListenSummary returns a compact summary of the active Rsync Server for Close Guard display.
func (a *AppState) RsyncDaemonListenSummary() string {
	if a == nil || a.RsyncDaemonUI == nil {
		return ""
	}
	u := a.RsyncDaemonUI
	if share := strings.TrimSpace(u.ShareURL.Peek()); share != "" {
		return share
	}
	return strings.TrimSpace(u.BindAddr.Peek())
}

func sanitizeRsyncModuleName(raw string) string {
	trimmed := strings.TrimSpace(raw)
	trimmed = strings.Trim(trimmed, "/\\")
	if trimmed == "" {
		return "share"
	}
	var b strings.Builder
	for _, r := range trimmed {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "share"
	}
	return b.String()
}

func primaryLANIPv4ForRsyncShare() string {
	for _, nic := range mydesk.ListBindableNetworkInterfaces() {
		if nic.IsWildcard || nic.IsLoopback {
			continue
		}
		if ip := strings.TrimSpace(nic.IP); ip != "" {
			return ip
		}
	}
	return ""
}

func buildRsyncShareDisplayURL(boundAddr, modName, authUser string) string {
	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return "rsync://" + boundAddr + "/" + modName + "/"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		if lanIP := primaryLANIPv4ForRsyncShare(); lanIP != "" {
			host = lanIP
		} else {
			host = "127.0.0.1"
		}
	}
	hostPort := net.JoinHostPort(host, port)
	if u := strings.TrimSpace(authUser); u != "" {
		return fmt.Sprintf("rsync://%s@%s/%s/", url.PathEscape(u), hostPort, modName)
	}
	return fmt.Sprintf("rsync://%s/%s/", hostPort, modName)
}

func buildRsyncInternalConnectURI(boundAddr, modName, authUser, authPass string) string {
	host, port, err := net.SplitHostPort(boundAddr)
	if err != nil {
		return "rsync://" + boundAddr + "/" + modName
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	u := &url.URL{
		Scheme: "rsync",
		Host:   net.JoinHostPort(host, port),
		Path:   "/",
	}
	if uname := strings.TrimSpace(authUser); uname != "" {
		u.User = url.User(uname)
	}
	if authPass != "" {
		q := u.Query()
		q.Set("cred_ref", rsync.RegisterEphemeralPassword(authPass))
		u.RawQuery = q.Encode()
	}
	return u.String()
}

func (a *AppState) refreshRsyncDaemonStatsBadge() {
	if a == nil || a.RsyncDaemonUI == nil {
		return
	}
	u := a.RsyncDaemonUI
	u.mu.Lock()
	srv := u.srv
	usingBin := u.usingBin
	u.mu.Unlock()
	if srv == nil {
		return
	}
	engine := "Pure-Go v27"
	if usingBin {
		engine = "Native rsyncd"
	}
	badge := fmt.Sprintf(
		a.TP("rsync.srv_running_fmt"),
		engine,
		srv.ActiveSessions(),
		formatByteCount(u.txBytes.Load()),
		formatByteCount(u.rxBytes.Load()),
	)
	a.RunOnUI(func() {
		u.StatsBadge.Set(badge)
	})
}

// StartRsyncDaemonServer launches the built-in Rsync daemon (pure-Go by default, or native `rsync --daemon` when requested and installed).
func (a *AppState) StartRsyncDaemonServer() (string, error) {
	if a == nil {
		return "", fmt.Errorf("nil app state")
	}
	if a.RsyncDaemonUI == nil {
		a.RsyncDaemonUI = NewRsyncDaemonUIState(a.localFilerDir)
	}
	u := a.RsyncDaemonUI
	a.StopRsyncDaemonServer()

	rootDir := strings.TrimSpace(u.RootDir.Peek())
	if rootDir == "" {
		rootDir = a.LocalFilerDir()
		u.RootDir.Set(rootDir)
	}
	fi, err := os.Stat(rootDir)
	if err != nil || !fi.IsDir() {
		msg := fmt.Sprintf("invalid shared directory: %s", rootDir)
		u.ErrorText.Set(msg)
		return "", fmt.Errorf("%s", msg)
	}

	modName := sanitizeRsyncModuleName(u.ModuleName.Peek())
	u.ModuleName.Set(modName)
	bindAddr := strings.TrimSpace(u.BindAddr.Peek())
	if bindAddr == "" {
		bindAddr = u.syncBindAddrFromParts()
	}
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8873"
		u.BindAddr.Set(bindAddr)
	}

	var users map[string]string
	authUser := strings.TrimSpace(u.AuthUser.Peek())
	authPass := u.AuthPass.Peek()
	if authUser != "" && authPass != "" {
		users = map[string]string{authUser: authPass}
	}

	wantNative := u.PreferNativeBin.Peek() && HasLocalRsyncBinary() && len(users) == 0
	u.txBytes.Store(0)
	u.rxBytes.Store(0)

	srv := rsync.NewServer(rsync.ServerConfig{
		ListenAddr: bindAddr,
		UseNative:  wantNative,
		Modules: []rsync.Module{
			{
				Name:     modName,
				Path:     rootDir,
				Comment:  "myterm Built-in Rsync Share",
				Writable: u.Writable.Peek(),
				Users:    users,
			},
		},
		OnEvent: func(ev rsync.TransferEvent) {
			if ev.Action == "pull" && ev.Bytes > 0 {
				u.txBytes.Add(uint64(ev.Bytes))
			} else if ev.Action == "push" && ev.Bytes > 0 {
				u.rxBytes.Add(uint64(ev.Bytes))
			}
			ts := ev.Timestamp
			if ts.IsZero() {
				ts = time.Now()
			}
			line := fmt.Sprintf("[%s] %s %s /%s/%s (%s)",
				ts.Format("15:04:05"),
				ev.RemoteAddr,
				strings.ToUpper(ev.Action),
				ev.Module,
				strings.TrimPrefix(ev.Path, "/"),
				formatByteCount(uint64(max(int64(0), ev.Bytes))),
			)
			if ev.Err != "" {
				line += " ERR: " + ev.Err
			}
			a.PostUI(func() {
				cur := u.RecentLogs.Peek()
				next := append(append([]string(nil), cur...), line)
				if len(next) > 120 {
					next = next[len(next)-120:]
				}
				u.RecentLogs.Set(next)
				a.refreshRsyncDaemonStatsBadge()
			})
		},
	})

	boundAddr, startErr := srv.Start(context.Background())
	if startErr != nil {
		u.ErrorText.Set(startErr.Error())
		u.Running.Set(false)
		a.PromptPrivilegeElevationIfDenied(startErr, "Rsync Server", "cap_net_bind_service+ep", nil)
		return "", startErr
	}

	usedNative := wantNative && srv.Addr() == ""
	if boundAddr == "" {
		boundAddr = bindAddr
	}
	shareURL := buildRsyncShareDisplayURL(boundAddr, modName, authUser)

	u.mu.Lock()
	u.srv = srv
	u.usingBin = usedNative
	u.mu.Unlock()

	u.ErrorText.Set("")
	u.ShareURL.Set(shareURL)
	u.Running.Set(true)
	a.refreshRsyncDaemonStatsBadge()
	a.StatusBanner.Set("Rsync Server listening on " + shareURL)
	return shareURL, nil
}

// StopRsyncDaemonServer stops the active built-in Rsync Server cleanly.
func (a *AppState) StopRsyncDaemonServer() {
	if a == nil || a.RsyncDaemonUI == nil {
		return
	}
	u := a.RsyncDaemonUI
	u.mu.Lock()
	srv := u.srv
	u.srv = nil
	u.usingBin = false
	u.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	a.RunOnUI(func() {
		u.Running.Set(false)
		u.ShareURL.Set("")
		u.StatsBadge.Set("")
	})
}

// MountLocalRsyncDaemonInFiler connects the built-in pure-Go Rsync VFS driver to the running local Rsync Server and mounts it in Filer.
func (a *AppState) MountLocalRsyncDaemonInFiler() error {
	if a == nil || a.RsyncDaemonUI == nil || !a.IsRsyncDaemonRunning() {
		return fmt.Errorf("rsync server is not running")
	}
	u := a.RsyncDaemonUI
	u.mu.Lock()
	srv := u.srv
	u.mu.Unlock()
	bound := u.BindAddr.Peek()
	if srv != nil && srv.Addr() != "" {
		bound = srv.Addr()
	}
	modName := sanitizeRsyncModuleName(u.ModuleName.Peek())
	rawURI := buildRsyncInternalConnectURI(bound, modName, u.AuthUser.Peek(), u.AuthPass.Peek())

	drv := rsync.NewDriver()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	sess, err := drv.Open(ctx, protocol.OpenRequest{URI: rawURI})
	if err != nil {
		u.ErrorText.Set(err.Error())
		return err
	}
	vfs, ok := sess.(protocol.VFSSession)
	if !ok {
		_ = sess.Close()
		return fmt.Errorf("rsync session does not implement VFSSession")
	}
	a.LeftDockOpen.Set(true)
	a.RevealPanel(PanelFiler)
	a.BindFilerToVFS(vfs, "/"+modName)
	a.StatusBanner.Set("Mounted Rsync VFS -> " + u.ShareURL.Peek())
	return nil
}

func renderRsyncDaemonControlsBody(app *AppState, compact bool) {
	if app.RsyncDaemonUI == nil {
		app.RsyncDaemonUI = NewRsyncDaemonUIState(app.localFilerDir)
	}
	u := app.RsyncDaemonUI
	running := u.Running.Get()
	shareURL := u.ShareURL.Get()
	stats := u.StatsBadge.Get()
	errTxt := u.ErrorText.Get()

	ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
		// Row 1: NIC Selector Dropdown + Refresh NICs + Port (always editable, hot-rebinds while running)
		nics := u.AvailableNICs.Get()
		selectedHost := strings.TrimSpace(u.BindHost.Get())
		if selectedHost == "" {
			selectedHost = "0.0.0.0"
		}
		nicValues := make([]string, 0, len(nics)+1)
		nicDisplayLabels := make([]string, 0, len(nics)+1)
		hostByLabel := make(map[string]string, len(nics)+1)
		labelByHost := make(map[string]string, len(nics)+1)
		seenHost := false
		for _, nic := range nics {
			val := strings.TrimSpace(nic.IP)
			if val == "" {
				continue
			}
			lbl := nic.DisplayLabel()
			if nic.IsWildcard {
				lbl = app.T("rsync.srv_nic_all")
			} else if nic.IsLoopback && (nic.Name == "" || nic.Name == "lo") {
				lbl = app.T("rsync.srv_nic_loopback")
			}
			if val == selectedHost {
				seenHost = true
			}
			nicValues = append(nicValues, val)
			nicDisplayLabels = append(nicDisplayLabels, lbl)
			hostByLabel[lbl] = val
			labelByHost[val] = lbl
		}
		customLbl := app.T("rsync.srv_nic_custom")
		nicValues = append(nicValues, "custom")
		nicDisplayLabels = append(nicDisplayLabels, customLbl)
		hostByLabel[customLbl] = "custom"
		labelByHost["custom"] = customLbl
		if !seenHost && selectedHost != "custom" {
			staleHost := selectedHost
			selectedHost = "custom"
			app.PostUI(func() {
				if u.BindHost.Peek() == staleHost {
					u.CustomBindIP.Set(staleHost)
					u.BindHost.Set("custom")
				}
			})
		}
		_ = nicValues

		selectedLabel := labelByHost[selectedHost]
		if selectedLabel == "" {
			selectedLabel = customLbl
		}
		if u.BindHostLabel == nil {
			u.BindHostLabel = ui.NewSignal(selectedLabel)
		} else if u.BindHostLabel.Peek() != selectedLabel {
			targetLabel := selectedLabel
			app.PostUI(func() {
				u.BindHostLabel.Set(targetLabel)
			})
		}

		ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
			ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
				ui.Text(app.T("rsync.srv_nic_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				GhostIconButton(IconRefresh, app.TP("rsync.srv_refresh_nics"), false, func() {
					app.RefreshRsyncDaemonNICs()
				})
			})
			ui.Select(u.BindHostLabel, nicDisplayLabels).
				OnChange(func() {
					next := hostByLabel[u.BindHostLabel.Peek()]
					if next == "" {
						return
					}
					u.BindHost.Set(next)
					if next != "custom" {
						app.ApplyRsyncDaemonBindLive()
					}
				}).
				Style(s.FontSize(11), s.Width(s.Fill), s.MinWidth(0))
		})

		if selectedHost == "custom" {
			ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.Text(app.T("rsync.srv_custom_ip_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(u.CustomBindIP).Placeholder("192.168.1.50").
					OnChange(func() { app.ApplyRsyncDaemonBindLive() }).
					Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0), s.MaxHeight(30))
			})
		}

		ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.End), s.MinWidth(0)).Children(func() {
			ui.Column().Style(s.Gap(3), s.MaxWidth(100), s.MinWidth(72)).Children(func() {
				ui.Text(app.T("rsync.srv_port_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(u.BindPort).Placeholder("8873").
					OnChange(func() { app.ApplyRsyncDaemonBindLive() }).
					Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0), s.MaxHeight(30))
			})
			ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
				ui.Text(app.T("rsync.srv_module_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(u.ModuleName).Placeholder("share").Disabled(running).
					Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0), s.MaxHeight(30))
			})
		})
		if running {
			ui.Text(app.T("rsync.srv_hot_rebind_note")).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
		}

		// Row 2: Shared Root Directory + Picker
		ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
			ui.Text(app.T("rsync.srv_dir_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
			ui.Row().Style(s.Gap(5), s.Width(s.Fill), s.Align(s.Center), s.MinWidth(0)).Children(func() {
				ui.TextInput(u.RootDir).Placeholder("/srv/rsync").Disabled(running).
					Style(s.Font("monospace"), s.FontSize(11), s.Grow(1), s.Basis(0), s.MinWidth(0), s.MaxHeight(30))
				ui.Button(app.T("conn.browse")).Disabled(running).OnClick(func() {
					app.OpenVisualFilePicker(PickerOpenDir, app.TP("rsync.srv_dir_lbl"), u.RootDir.Peek(), nil, func(chosen string) {
						u.RootDir.Set(chosen)
					})
				})
			})
		})

		// Row 3: Optional Auth User + Password
		ui.Row().Style(s.Gap(8), s.Width(s.Fill), s.Align(s.End), s.MinWidth(0)).Children(func() {
			ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
				ui.Text(app.T("rsync.srv_user_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(u.AuthUser).Placeholder("rsyncuser").Disabled(running).
					Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0), s.MaxHeight(30))
			})
			ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
				ui.Text(app.T("rsync.srv_pass_lbl")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				ui.TextInput(u.AuthPass).Password(true).Placeholder("optional").Disabled(running).
					Style(s.Font("monospace"), s.FontSize(11), s.Width(s.Fill), s.MinWidth(0), s.MaxHeight(30))
			})
		})

		// Row 4: Writable & Native-Preferred Switches
		ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
			ui.Checkbox(u.Writable, app.T("rsync.srv_writable")).Disabled(running)
			ui.Checkbox(u.PreferNativeBin, app.T("rsync.srv_prefer_native")).Disabled(running)
		})

		if errTxt != "" {
			ui.Text(errTxt).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
		}

		// Row 5: Live URL, Telemetry & Start/Stop/Mount Actions
		if running && shareURL != "" {
			ui.Column().Style(
				s.Width(s.Fill),
				s.Padding(7, 9),
				s.Gap(5),
				s.Radius(5),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Success),
			).Children(func() {
				ui.Text(shareURL).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Palette.Success), s.SingleLine(true))
				if stats != "" {
					ui.Text(stats).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				}
				ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center)).Children(func() {
					GhostPillButton(app.T("rsync.srv_copy_url"), shareURL, false, func() {
						app.CopyTextToClipboard(shareURL)
						app.StatusBanner.Set("Copied " + shareURL)
					})
					GhostPillButton(app.T("rsync.srv_mount_filer"), app.TP("rsync.srv_mount_filer"), true, func() {
						_ = app.MountLocalRsyncDaemonInFiler()
					})
					if !compact {
						ui.Button(app.T("rsync.srv_stop")).OnClick(func() {
							app.StopRsyncDaemonServer()
						})
					}
				})
			})
		} else if !compact {
			ui.Row().Style(s.Justify(s.End), s.Width(s.Fill)).Children(func() {
				ui.PrimaryButton(app.T("rsync.srv_start")).OnClick(func() {
					_, _ = app.StartRsyncDaemonServer()
				})
			})
		}
	})
}

// RenderRsyncDaemonToolkitCard mounts the collapsible Built-in Rsync Server card inside the Toolkit panel.
func RenderRsyncDaemonToolkitCard(app *AppState) {
	if app == nil {
		return
	}
	if app.RsyncDaemonUI == nil {
		app.RsyncDaemonUI = NewRsyncDaemonUIState(app.localFilerDir)
	}
	u := app.RsyncDaemonUI

	RenderToolkitCollapsibleSection(
		app,
		"rsync_daemon",
		IconFolder,
		func() string { return app.T("rsync.srv_title") },
		func() bool { return u.Running.Get() },
		func() {
			running := u.Running.Get()
			lbl := app.T("rsync.srv_start")
			if running {
				lbl = app.T("rsync.srv_stop")
			}
			RenderToolkitServiceSwitch(lbl, running, false, func(next bool) {
				if next {
					_, _ = app.StartRsyncDaemonServer()
				} else {
					app.StopRsyncDaemonServer()
				}
			})
		},
		nil,
		func() {
			app.EnsureRsyncDaemonNICsProbed()
			renderRsyncDaemonControlsBody(app, true)
		},
	)
}

// RenderRsyncDaemonStudioPane renders the full Built-in Rsync Server studio tab inside the Transfer & Sync Center modal.
func RenderRsyncDaemonStudioPane(app *AppState) {
	if app == nil {
		return
	}
	if app.RsyncDaemonUI == nil {
		app.RsyncDaemonUI = NewRsyncDaemonUIState(app.localFilerDir)
	}
	app.EnsureRsyncDaemonNICsProbed()
	u := app.RsyncDaemonUI

	ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(
			s.Width(s.Fill),
			s.Padding(10, 12),
			s.Gap(8),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			renderRsyncDaemonControlsBody(app, false)
		})

		ui.ScrollView().Style(
			s.Grow(1),
			s.Width(s.Fill),
			s.Padding(8, 10),
			s.Radius(5),
			s.Background(s.Palette.Background),
			s.BorderWidth(1),
			s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Dynamic(func() {
				logs := u.RecentLogs.Get()
				if len(logs) == 0 {
					ui.Text(app.T("rsync.log_empty")).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					return
				}
				ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
					for _, ln := range logs {
						ui.Text(ln).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Text))
					}
				})
			})
		})
	})
}
