// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file hdc_driver.go
 * @brief Workbench integration for the OpenHarmony / HarmonyOS Device Connector (HDC)
 *        protocol driver under the independent Devices & Debug category (FamilyDevice),
 *        including :8710 Server target discovery, tconn TCP target attach, :55555 Direct
 *        TCP hdcd connection, SSH jump-host bridging, and Vault bookmark round-trip.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/hdc"
	"myterm/pkg/protocol"
)

const hdcAccentHex = "#0ea5e9" // High-contrast Sky Blue accent distinguishing OpenHarmony HDC from Android ADB Lime

// RegisterHDCDriver registers the OpenHarmony HDC protocol driver with SSH jump-host resolution.
func RegisterHDCDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	drv := hdc.NewDriver()
	if app != nil {
		drv.SSHResolver = app.resolveHDCSSHTransport
	}
	_ = reg.Register(drv)
}

func (a *AppState) resolveHDCSSHTransport(ctx context.Context, cfg hdc.EndpointConfig) (protocol.TransportDialer, error) {
	if a == nil {
		return nil, errors.New("hdc: workbench app state unavailable")
	}
	bmID := strings.TrimSpace(cfg.SSHBookmarkID)
	if strings.HasPrefix(bmID, "tab:") {
		tabID := strings.TrimPrefix(bmID, "tab:")
		for _, t := range a.Tabs.Peek() {
			if t != nil && t.ID == tabID {
				if sshSess, ok := t.Session().(*protocol.SSHSession); ok && sshSess != nil && sshSess.State() == protocol.StateConnected {
					return sshSess.Dialer(), nil
				}
			}
		}
	}

	targetSSHURI := ""
	if bmID != "" && !strings.HasPrefix(bmID, "tab:") {
		for _, bm := range a.Bookmarks.Peek() {
			if bm.ID == bmID && ExtractURIScheme(bm.URI) == "ssh" {
				targetSSHURI = bm.URI
				break
			}
		}
	}
	if targetSSHURI == "" {
		for _, t := range a.Tabs.Peek() {
			if t == nil || t.Kind != TabKindSession {
				continue
			}
			sshSess, ok := t.Session().(*protocol.SSHSession)
			if !ok || sshSess == nil || sshSess.State() != protocol.StateConnected {
				continue
			}
			if _, pCfg, pErr := protocol.ParseURI(t.RawURI); pErr == nil {
				p := pCfg.Int("port")
				if p <= 0 {
					p = 22
				}
				wantP := cfg.SSHPort
				if wantP <= 0 {
					wantP = 22
				}
				if strings.EqualFold(pCfg.String("host"), cfg.SSHHost) && p == wantP {
					if cfg.SSHUser == "" || strings.EqualFold(pCfg.String("user"), cfg.SSHUser) {
						return sshSess.Dialer(), nil
					}
				}
			}
		}
		if strings.TrimSpace(cfg.SSHHost) == "" {
			return nil, errors.New("hdc+ssh: missing SSH jump host")
		}
		port := cfg.SSHPort
		if port <= 0 {
			port = 22
		}
		u := &url.URL{
			Scheme: "ssh",
			Host:   net.JoinHostPort(cfg.SSHHost, strconv.Itoa(port)),
		}
		if cfg.SSHUser != "" {
			u.User = url.User(cfg.SSHUser)
		}
		targetSSHURI = u.String()
	}

	if a.Registry == nil {
		return nil, errors.New("hdc+ssh: protocol registry unavailable")
	}
	sess, err := a.Registry.OpenURI(ctx, targetSSHURI, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
	if err != nil {
		return nil, err
	}
	sshSess, ok := sess.(*protocol.SSHSession)
	if !ok || sshSess == nil {
		_ = sess.Close()
		return nil, errors.New("hdc+ssh: target session is not SSH")
	}
	return sshSess.Dialer(), nil
}

// HDCNewConnUIState holds reactive form signals for OpenHarmony HDC inside New Connection -> Devices
// and the standalone OpenHarmony Device Discovery modal.
type HDCNewConnUIState struct {
	TransportMode  *ui.Signal[string] // "server", "direct", "ssh"
	ServerAddr     *ui.Signal[string]
	SelectedKey    *ui.Signal[string]
	DiscoveredDevs *ui.Signal[[]hdc.TargetInfo]
	DiscoverBusy   *ui.Signal[bool]

	DirectHost *ui.Signal[string]
	DirectPort *ui.Signal[string]

	TConnAddr      *ui.Signal[string]
	TConnBusy      *ui.Signal[bool]
	TConnResultMsg *ui.Signal[string]
	TConnResultErr *ui.Signal[bool]

	SSHSourceMode *ui.Signal[string] // "saved" or "custom"
	SavedSSHID    *ui.Signal[string]
	SSHHost       *ui.Signal[string]
	SSHPort       *ui.Signal[string]
	SSHUser       *ui.Signal[string]

	InitialDir *ui.Signal[string]
	PrivMode   *ui.Signal[string] // "" or "root"
	ScreenFPS  *ui.Signal[string]

	RemoteSSHDevs      *ui.Signal[[]hdc.TargetInfo]
	RemoteSSHBusy      *ui.Signal[bool]
	CustomServerOpen   *ui.Signal[bool]
	DiscoveryModalOpen *ui.Signal[bool]
	autoScanned        atomic.Bool
	opGen              atomic.Uint64
}

var hdcNewConnUIStore sync.Map // map[*AppState]*HDCNewConnUIState

func (a *AppState) ensureHDCNewConnUI() *HDCNewConnUIState {
	if a == nil {
		return newHDCNewConnUIState()
	}
	if v, ok := hdcNewConnUIStore.Load(a); ok {
		return v.(*HDCNewConnUIState)
	}
	st := newHDCNewConnUIState()
	actual, _ := hdcNewConnUIStore.LoadOrStore(a, st)
	return actual.(*HDCNewConnUIState)
}

func newHDCNewConnUIState() *HDCNewConnUIState {
	return &HDCNewConnUIState{
		TransportMode:      ui.NewSignal("server"),
		ServerAddr:         ui.NewSignal(hdc.DefaultServerAddr),
		SelectedKey:        ui.NewSignal(""),
		DiscoveredDevs:     ui.NewSignalFunc([]hdc.TargetInfo{}, nil),
		DiscoverBusy:       ui.NewSignal(false),
		DirectHost:         ui.NewSignal(""),
		DirectPort:         ui.NewSignal("55555"),
		TConnAddr:          ui.NewSignal(""),
		TConnBusy:          ui.NewSignal(false),
		TConnResultMsg:     ui.NewSignal(""),
		TConnResultErr:     ui.NewSignal(false),
		SSHSourceMode:      ui.NewSignal("saved"),
		SavedSSHID:         ui.NewSignal(""),
		SSHHost:            ui.NewSignal(""),
		SSHPort:            ui.NewSignal("22"),
		SSHUser:            ui.NewSignal("root"),
		InitialDir:         ui.NewSignal("/data/local/tmp"),
		PrivMode:           ui.NewSignal(""),
		ScreenFPS:          ui.NewSignal("30"),
		RemoteSSHDevs:      ui.NewSignalFunc([]hdc.TargetInfo{}, nil),
		RemoteSSHBusy:      ui.NewSignal(false),
		CustomServerOpen:   ui.NewSignal(false),
		DiscoveryModalOpen: ui.NewSignal(false),
	}
}

func (a *AppState) resetHDCNewConnUI() {
	st := a.ensureHDCNewConnUI()
	st.opGen.Add(1)
	st.DiscoverBusy.Set(false)
	st.TConnBusy.Set(false)
	st.TConnResultMsg.Set("")
	st.TConnResultErr.Set(false)
	st.RemoteSSHBusy.Set(false)
	st.CustomServerOpen.Set(false)
	st.autoScanned.Store(false)
}

// OpenHDCDeviceSession opens a unified 4-mode OpenHarmony HDC session tab (Terminal | Screen | Files | Studio).
func (a *AppState) OpenHDCDeviceSession(rawURI, customTitle string, initialView ViewMode) *TabSession {
	if a == nil {
		return nil
	}
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		rawURI = "hdc://usb"
	}
	caps := CapabilitiesForURI(rawURI)
	mode := caps.SanitizeView(initialView)
	title := strings.TrimSpace(customTitle)
	if title == "" {
		title = DeriveDefaultConnectionTitle(ExtractURIScheme(rawURI), nil, rawURI)
	}
	return a.OpenProtocolSessionAsync(title, rawURI, ProtocolAccentHexForURI(rawURI), mode, nil, nil)
}

// TriggerHDCServerScan scans OpenHarmony targets attached to the configured HDC server (:8710) asynchronously.
func (a *AppState) TriggerHDCServerScan() {
	if a == nil {
		return
	}
	st := a.ensureHDCNewConnUI()
	gen := st.opGen.Add(1)
	srvAddr := strings.TrimSpace(st.ServerAddr.Peek())
	if srvAddr == "" {
		srvAddr = hdc.DefaultServerAddr
	}
	st.DiscoverBusy.Set(true)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		targets, err := hdc.ListTargets(ctx, nil, srvAddr)
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.DiscoverBusy.Set(false)
			if err != nil {
				st.DiscoveredDevs.Set(nil)
				return
			}
			st.DiscoveredDevs.Set(targets)
			if srvAddr != hdc.DefaultServerAddr && strings.TrimSpace(st.SelectedKey.Peek()) == "" && len(targets) == 1 {
				st.SelectedKey.Set(targets[0].ConnectKey)
			}
		})
	}()
}

// TriggerHDCRemoteSSHScan tunnels through the selected SSH jump host to discover remote attached OpenHarmony targets.
func (a *AppState) TriggerHDCRemoteSSHScan() {
	if a == nil {
		return
	}
	st := a.ensureHDCNewConnUI()
	if st.RemoteSSHBusy.Peek() {
		return
	}
	var cfg hdc.EndpointConfig
	cfg.Mode = hdc.ModeSSHTunnel
	if st.SSHSourceMode.Peek() == "saved" {
		selID := strings.TrimSpace(st.SavedSSHID.Peek())
		cfg.SSHBookmarkID = selID
		for _, opt := range a.collectPVESSHOptions() {
			if opt.ID == selID {
				cfg.SSHHost = opt.Host
				cfg.SSHPort = opt.Port
				cfg.SSHUser = opt.User
				break
			}
		}
	} else {
		cfg.SSHHost = strings.TrimSpace(st.SSHHost.Peek())
		cfg.SSHUser = strings.TrimSpace(st.SSHUser.Peek())
		if p, err := strconv.Atoi(strings.TrimSpace(st.SSHPort.Peek())); err == nil && p > 0 {
			cfg.SSHPort = p
		} else {
			cfg.SSHPort = 22
		}
	}
	if cfg.SSHHost == "" && cfg.SSHBookmarkID == "" {
		a.ToastWarn("SSH", a.TP("hdc.err_ssh_required"))
		return
	}
	srvAddr := strings.TrimSpace(st.ServerAddr.Peek())
	if srvAddr == "" {
		srvAddr = hdc.DefaultServerAddr
	}
	gen := st.opGen.Add(1)
	st.RemoteSSHBusy.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		dialer, err := a.resolveHDCSSHTransport(ctx, cfg)
		var targets []hdc.TargetInfo
		if err == nil && dialer != nil {
			targets, err = hdc.ListTargets(ctx, dialer.DialContext, srvAddr)
		}
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.RemoteSSHBusy.Set(false)
			if err != nil {
				st.RemoteSSHDevs.Set(nil)
				a.ToastError("HDC SSH", err.Error())
				return
			}
			st.RemoteSSHDevs.Set(targets)
		})
	}()
}

// TriggerHDCTCPConnect executes `tconn <ip:port>` against the configured HDC server (:8710) asynchronously.
func (a *AppState) TriggerHDCTCPConnect() {
	if a == nil {
		return
	}
	st := a.ensureHDCNewConnUI()
	if st.TConnBusy.Peek() {
		return
	}
	targetAddr := strings.TrimSpace(st.TConnAddr.Peek())
	if targetAddr == "" {
		st.TConnResultErr.Set(true)
		st.TConnResultMsg.Set(a.TP("hdc.err_tconn_required"))
		return
	}
	srvAddr := strings.TrimSpace(st.ServerAddr.Peek())
	if srvAddr == "" {
		srvAddr = hdc.DefaultServerAddr
	}
	gen := st.opGen.Add(1)
	st.TConnBusy.Set(true)
	st.TConnResultMsg.Set("")
	st.TConnResultErr.Set(false)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		msg, err := hdc.ConnectTCPTarget(ctx, nil, srvAddr, targetAddr)
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.TConnBusy.Set(false)
			if err != nil {
				st.TConnResultErr.Set(true)
				st.TConnResultMsg.Set(err.Error())
				a.ToastError(a.TP("hdc.tconn_err"), err.Error())
				return
			}
			st.TConnResultErr.Set(false)
			st.TConnResultMsg.Set(msg)
			st.SelectedKey.Set(targetAddr)
			a.ToastSuccess(a.TP("hdc.tconn_ok"), targetAddr)
			a.TriggerHDCServerScan()
		})
	}()
}

// SyncHDCNewConnIntoSnapshot projects HDCNewConnUIState into protocol.ConfigMap and returns (scheme, canonicalURI).
func (a *AppState) SyncHDCNewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) (string, string) {
	st := a.ensureHDCNewConnUI()
	mode := st.TransportMode.Peek()
	initDir := strings.TrimSpace(st.InitialDir.Peek())
	if initDir == "" {
		initDir = "/data/local/tmp"
	}
	priv := strings.TrimSpace(st.PrivMode.Peek())
	fps, _ := strconv.Atoi(strings.TrimSpace(st.ScreenFPS.Peek()))
	if fps <= 0 {
		fps = 30
	} else if fps > 120 {
		fps = 120
	}

	cfg := hdc.EndpointConfig{
		InitialDir:    initDir,
		PrivilegeMode: priv,
		ScreenMaxFPS:  fps,
	}

	switch mode {
	case "direct":
		cfg.Scheme = "hdc+tcp"
		cfg.Mode = hdc.ModeDirectTCP
		host := strings.TrimSpace(st.DirectHost.Peek())
		portStr := strings.TrimSpace(st.DirectPort.Peek())
		port, err := strconv.Atoi(portStr)
		if err != nil || port <= 0 {
			port = hdc.DefaultDevicePort
		}
		if host != "" {
			if h, pStr, sErr := net.SplitHostPort(host); sErr == nil {
				host = h
				if p2, pErr := strconv.Atoi(pStr); pErr == nil && p2 > 0 {
					port = p2
				}
			}
			cfg.DeviceAddr = net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(port))
		}
		snap["host"] = host
		snap["port"] = port

	case "ssh":
		cfg.Scheme = "hdc+ssh"
		cfg.Mode = hdc.ModeSSHTunnel
		cfg.ConnectKey = strings.TrimSpace(st.SelectedKey.Peek())
		if st.SSHSourceMode.Peek() == "saved" {
			selID := strings.TrimSpace(st.SavedSSHID.Peek())
			cfg.SSHBookmarkID = selID
			snap["ssh_bookmark"] = selID
			if strings.HasPrefix(selID, "tab:") {
				tabID := strings.TrimPrefix(selID, "tab:")
				for _, t := range a.Tabs.Peek() {
					if t != nil && t.ID == tabID {
						if _, pCfg, pErr := protocol.ParseURI(t.RawURI); pErr == nil {
							cfg.SSHHost = pCfg.String("host")
							cfg.SSHPort = pCfg.Int("port")
							cfg.SSHUser = pCfg.String("user")
						}
					}
				}
			} else {
				for _, bm := range a.Bookmarks.Peek() {
					if bm.ID == selID {
						if _, pCfg, pErr := protocol.ParseURI(bm.URI); pErr == nil {
							cfg.SSHHost = pCfg.String("host")
							cfg.SSHPort = pCfg.Int("port")
							cfg.SSHUser = pCfg.String("user")
						}
					}
				}
			}
		} else {
			cfg.SSHHost = strings.TrimSpace(st.SSHHost.Peek())
			p, _ := strconv.Atoi(strings.TrimSpace(st.SSHPort.Peek()))
			if p <= 0 {
				p = 22
			}
			cfg.SSHPort = p
			cfg.SSHUser = strings.TrimSpace(st.SSHUser.Peek())
		}
		if cfg.SSHHost == "" {
			cfg.SSHHost = "localhost"
		}
		snap["host"] = cfg.SSHHost
		snap["port"] = cfg.SSHPort

	default: // "server"
		cfg.Scheme = "hdc"
		cfg.Mode = hdc.ModeServerSocket
		srv := strings.TrimSpace(st.ServerAddr.Peek())
		if srv == "" {
			srv = hdc.DefaultServerAddr
		}
		if _, _, err := net.SplitHostPort(srv); err != nil {
			srv = net.JoinHostPort(srv, "8710")
		}
		cfg.ServerAddr = srv
		cfg.ConnectKey = strings.TrimSpace(st.SelectedKey.Peek())
		h, pStr, _ := net.SplitHostPort(srv)
		p, _ := strconv.Atoi(pStr)
		if p <= 0 {
			p = 8710
		}
		snap["host"] = h
		snap["port"] = p
	}

	snap["key"] = cfg.ConnectKey
	snap["dir"] = cfg.InitialDir
	snap["priv"] = cfg.PrivilegeMode
	snap["fps"] = cfg.ScreenMaxFPS
	return cfg.Scheme, cfg.FormatURI()
}

// LoadHDCBookmarkIntoDialog hydrates HDCNewConnUIState from a saved Bookmark for lossless editing.
func (a *AppState) LoadHDCBookmarkIntoDialog(bm Bookmark) bool {
	if a == nil || !hdc.IsHDCURI(bm.URI) {
		return false
	}
	cfg, err := hdc.ParseURI(bm.URI)
	if err != nil {
		return false
	}
	st := a.ensureHDCNewConnUI()
	a.resetHDCNewConnUI()
	st.InitialDir.Set(cfg.InitialDir)
	st.PrivMode.Set(cfg.PrivilegeMode)
	st.ScreenFPS.Set(strconv.Itoa(cfg.ScreenMaxFPS))

	switch cfg.Mode {
	case hdc.ModeDirectTCP:
		st.TransportMode.Set("direct")
		h, pStr, sErr := net.SplitHostPort(cfg.DeviceAddr)
		if sErr != nil {
			h = cfg.DeviceAddr
			pStr = "55555"
		}
		st.DirectHost.Set(h)
		st.DirectPort.Set(pStr)

	case hdc.ModeSSHTunnel:
		st.TransportMode.Set("ssh")
		st.SelectedKey.Set(cfg.ConnectKey)
		if cfg.SSHBookmarkID != "" {
			st.SSHSourceMode.Set("saved")
			st.SavedSSHID.Set(cfg.SSHBookmarkID)
		} else {
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(cfg.SSHHost)
			p := cfg.SSHPort
			if p <= 0 {
				p = 22
			}
			st.SSHPort.Set(strconv.Itoa(p))
			st.SSHUser.Set(cfg.SSHUser)
		}

	default:
		st.TransportMode.Set("server")
		st.ServerAddr.Set(cfg.ServerAddr)
		st.CustomServerOpen.Set(cfg.ServerAddr != "" && cfg.ServerAddr != hdc.DefaultServerAddr)
		if strings.EqualFold(cfg.ConnectKey, "usb") {
			st.SelectedKey.Set("")
		} else {
			st.SelectedKey.Set(cfg.ConnectKey)
		}
	}
	return true
}

// RenderNewConnHDCSection renders the OpenHarmony HDC connection form inside New Connection -> Devices.
func RenderNewConnHDCSection(app *AppState, d *NewConnDialogState) {
	st := app.ensureHDCNewConnUI()
	if st.TransportMode.Peek() == "server" && st.autoScanned.CompareAndSwap(false, true) {
		app.TriggerHDCServerScan()
	}

	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		// 1. Transport Mode Segmented Switcher (Local Server :8710 | Direct TCP :55555 | Remote SSH Jump)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := st.TransportMode.Get()
			modes := []struct {
				id  string
				key string
			}{
				{"server", "hdc.mode_server"},
				{"direct", "hdc.mode_direct"},
				{"ssh", "hdc.mode_ssh"},
			}
			ui.Row().Style(
				s.Gap(4), s.Padding(3), s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Wrap(true), s.Width(s.Fill),
			).Children(func() {
				for _, m := range modes {
					mID := m.id
					active := curMode == mID
					bg := s.Transparent
					fg := s.Palette.TextMuted
					w := s.Regular
					if active {
						bg = s.Hex(hdcAccentHex)
						fg = s.ContrastText(bg)
						w = s.Semibold
					}
					lbl := app.T(m.key)
					ui.ButtonBase().Label(lbl).OnClick(func() {
						st.TransportMode.Set(mID)
						d.ValidationErr.Set("")
					}).Style(
						s.Grow(1), s.Basis(0), s.MinWidth(110), s.Height(26), s.Padding(0, 8),
						s.Align(s.Center), s.Justify(s.Center), s.Radius(3),
						s.Background(bg), s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(w), s.TextColor(fg), s.SingleLine(true))
					})
				}
			})
		})

		// 2. Transport-Specific Form
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			switch st.TransportMode.Get() {
			case "direct":
				renderHDCDirectTCPForm(app, st)
			case "ssh":
				renderHDCSSHJumpForm(app, st)
			default:
				renderHDCServerForm(app, st)
			}
		})

		// 3. Common Device Options: Initial Directory | Privilege Context | Max Screen FPS
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			ui.Column().Style(
				s.Padding(8, 10), s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					labeledFlexControl(func() string { return app.T("hdc.init_dir") }, func() {
						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.InitialDir).Placeholder("/data/local/tmp").Label("HDC Initial Dir").Style(s.Width(s.Fill))
							curDir := strings.TrimSpace(st.InitialDir.Get())
							ui.Row().Style(s.Gap(4), s.Wrap(true)).Children(func() {
								for _, preset := range []string{"/data/local/tmp", "/storage/media/100/local/files", "/data/log"} {
									dirVal := preset
									shortLbl := dirVal
									if strings.HasPrefix(dirVal, "/storage/") {
										shortLbl = "local/files"
									}
									GhostPillButton(shortLbl, dirVal, curDir == dirVal, func() {
										st.InitialDir.Set(dirVal)
									})
								}
							})
						})
					})
					labeledFlexControl(func() string { return app.T("adb.priv_label") }, func() {
						opts := []string{"", "root"}
						ui.SelectNamed(st.PrivMode, opts, func(v string) string {
							if v == "root" {
								return app.T("hdc.priv_root")
							}
							return app.T("adb.priv_shell")
						}).Style(s.Width(s.Fill))
					})
					labeledFlexControl(func() string { return app.T("adb.screen_fps") }, func() {
						fpsOpts := []string{"15", "30", "60", "90", "120"}
						curFPS := strings.TrimSpace(st.ScreenFPS.Peek())
						if curFPS != "" && curFPS != "15" && curFPS != "30" && curFPS != "60" && curFPS != "90" && curFPS != "120" {
							fpsOpts = append([]string{curFPS}, fpsOpts...)
						}
						ui.SelectNamed(st.ScreenFPS, fpsOpts, func(v string) string { return v + " FPS" }).Style(s.Width(s.Fill))
					})
				})
			})
		})
	})
}

func renderHDCServerForm(app *AppState, st *HDCNewConnUIState) {
	launchInstantUSB := func(view ViewMode) {
		_, uri := app.SyncHDCNewConnIntoSnapshot(app.DraftState, protocol.ConfigMap{})
		app.resetHDCNewConnUI()
		if app.DraftState != nil {
			app.DraftState.ValidationErr.Set("")
			app.DraftState.EditingBookmarkID.Set("")
		}
		app.NewConnOpen.Set(false)
		app.OpenHDCDeviceSession(uri, "", view)
	}

	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(
			s.Padding(8, 10), s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1), s.BorderColor(s.Hex(hdcAccentHex)),
			s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(200)).Children(func() {
				ui.Icon(IconDeviceMobile).Style(s.Width(15), s.Height(15), s.TextColor(s.Hex(hdcAccentHex)), s.Shrink(0))
				ui.Text(func() string { return app.T("hdc.usb_plug_hint") }).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.Text))
			})
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
				SecondaryButtonSM(app.T("adb.usb_quick_screen"), func() {
					launchInstantUSB(ViewModeDesktop)
				})
				ui.PrimaryButton(app.T("adb.usb_quick_vt")).OnClick(func() {
					launchInstantUSB(ViewModeVT)
				})
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			devs := st.DiscoveredDevs.Get()
			curKey := strings.TrimSpace(st.SelectedKey.Get())
			busy := st.DiscoverBusy.Get()
			customOpen := st.CustomServerOpen.Get()

			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("adb.usb_auto_chip"), "hdc://usb", curKey == "", func() {
					st.SelectedKey.Set("")
				})
				for _, dv := range devs {
					dev := dv
					active := curKey == dev.ConnectKey
					GhostPillButton(dev.DisplayLabel(), dev.ConnectKey, active, func() {
						st.SelectedKey.Set(dev.ConnectKey)
					})
				}
				ui.Spacer()
				scanLbl := app.T("hdc.btn_scan_targets")
				if busy {
					scanLbl = app.T("adb.scanning")
				}
				GhostPillButton(scanLbl, scanLbl, false, func() {
					app.TriggerHDCServerScan()
				})
				GhostPillButton(app.T("adb.custom_daemon_toggle"), hdc.DefaultServerAddr, customOpen, func() {
					st.CustomServerOpen.Update(func(v bool) bool { return !v })
				})
			})
		})

		ui.Dynamic(func() {
			if !st.CustomServerOpen.Get() {
				return
			}
			ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
				labeledFlexControl(func() string { return app.T("hdc.server_addr") }, func() {
					ui.TextInput(st.ServerAddr).Placeholder(hdc.DefaultServerAddr).Label("HDC Server Addr").Style(s.Width(s.Fill))
				})
			})
		})
	})
}

func renderHDCDirectTCPForm(app *AppState, st *HDCNewConnUIState) {
	ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
		labeledFlexControl(func() string { return app.T("hdc.direct_host") + " *" }, func() {
			ui.TextInput(st.DirectHost).Placeholder("192.168.1.60").Label("HDC Direct Host").Style(s.Width(s.Fill))
		})
		labeledFlexControl(func() string { return app.T("hdc.direct_port") }, func() {
			ui.TextInput(st.DirectPort).Placeholder("55555").Keyboard(ui.KeyboardNumber).Label("HDC Direct Port").Style(s.Width(s.Fill))
		})
	})
}

func renderHDCSSHJumpForm(app *AppState, st *HDCNewConnUIState) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		opts := app.collectPVESSHOptions()
		labeledFullWidthControl(func() string { return app.T("adb.ssh_source") }, func() {
			srcOpts := []string{"saved", "custom"}
			ui.SelectNamed(st.SSHSourceMode, srcOpts, func(v string) string {
				if v == "custom" {
					return app.T("adb.ssh_custom")
				}
				return app.T("adb.ssh_saved")
			}).Style(s.Width(s.Fill))
		})

		ui.Dynamic(func() {
			if st.SSHSourceMode.Get() == "saved" && len(opts) > 0 {
				ids := make([]string, len(opts))
				lbls := make(map[string]string, len(opts))
				cur := st.SavedSSHID.Peek()
				found := false
				for i, o := range opts {
					ids[i] = o.ID
					lbls[o.ID] = o.Label
					if o.ID == cur {
						found = true
					}
				}
				if !found && len(ids) > 0 {
					st.SavedSSHID.Set(ids[0])
				}
				labeledFullWidthControl(func() string { return app.T("adb.ssh_target") }, func() {
					ui.SelectNamed(st.SavedSSHID, ids, func(id string) string { return lbls[id] }).Style(s.Width(s.Fill))
				})
				return
			}
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				labeledFlexControl(func() string { return app.T("device.ssh_host") + " *" }, func() {
					ui.TextInput(st.SSHHost).Placeholder("10.0.0.10").Label("HDC SSH Host").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("device.ssh_port") }, func() {
					ui.TextInput(st.SSHPort).Placeholder("22").Keyboard(ui.KeyboardNumber).Label("HDC SSH Port").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("device.ssh_user") }, func() {
					ui.TextInput(st.SSHUser).Placeholder("root").Label("HDC SSH User").Style(s.Width(s.Fill))
				})
			})
		})

		// Remote OpenHarmony Device Discovery Strip (zero raw ConnectKey typing required)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			rDevs := st.RemoteSSHDevs.Get()
			curKey := strings.TrimSpace(st.SelectedKey.Get())
			busy := st.RemoteSSHBusy.Get()
			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("adb.ssh_auto_chip"), "", curKey == "", func() {
					st.SelectedKey.Set("")
				})
				for _, dv := range rDevs {
					dev := dv
					GhostPillButton(dev.DisplayLabel(), dev.ConnectKey, curKey == dev.ConnectKey, func() {
						st.SelectedKey.Set(dev.ConnectKey)
					})
				}
				ui.Spacer()
				scanLbl := app.T("adb.btn_scan_remote_ssh")
				if busy {
					scanLbl = app.T("adb.scanning")
				}
				GhostPillButton(scanLbl, scanLbl, false, func() {
					app.TriggerHDCRemoteSSHScan()
				})
			})
		})
	})
}

// OpenHDCDeviceDiscoveryModal opens the standalone OpenHarmony Device Discovery & TCP Connect modal.
func (a *AppState) OpenHDCDeviceDiscoveryModal() {
	if a == nil {
		return
	}
	st := a.ensureHDCNewConnUI()
	st.DiscoveryModalOpen.Set(true)
	a.TriggerHDCServerScan()
}

// RenderHDCDeviceDiscoveryModal mounts the standalone OpenHarmony HDC target discovery & tconn modal.
func RenderHDCDeviceDiscoveryModal(app *AppState) {
	if app == nil {
		return
	}
	st := app.ensureHDCNewConnUI()

	ui.Watch(st.DiscoveryModalOpen.Get, func(open, was bool) {
		if was && !open {
			app.resetHDCNewConnUI()
		}
	})

	ui.DialogBase(st.DiscoveryModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Width(s.Fill), s.Height(s.Fill),
			s.Align(s.Center), s.Justify(s.Center),
			s.Background(StudioModalBackdropColor()),
		)
		panel.OnClick(func() {}).Style(
			s.Width(580), s.MaxHeight(600),
			s.Padding(16, 18), s.Gap(12), s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Icon(IconDeviceMobile).Style(s.Width(16), s.Height(16), s.TextColor(s.Hex(hdcAccentHex)))
					ui.Text(func() string { return app.T("hdc.disc_modal_title") }).
						Style(s.FontSize(14), s.FontWeight(s.Semibold))
				})
				GhostIconButton(IconClose, app.TP("conn.close")+" (Esc)", false, func() {
					st.DiscoveryModalOpen.Set(false)
				})
			})

			ui.ScrollView().Style(s.Grow(1), s.Shrink(1), s.MinHeight(0), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(2, 4)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						customOpen := st.CustomServerOpen.Get()
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
								SecondaryButtonSM(app.T("hdc.btn_scan_targets"), func() {
									app.TriggerHDCServerScan()
								})
								ui.Spacer()
								GhostPillButton(app.T("adb.custom_daemon_toggle"), hdc.DefaultServerAddr, customOpen, func() {
									st.CustomServerOpen.Update(func(v bool) bool { return !v })
								})
							})
							if customOpen {
								labeledFullWidthControl(func() string { return app.T("hdc.server_addr") }, func() {
									ui.TextInput(st.ServerAddr).Placeholder(hdc.DefaultServerAddr).Label("HDC Modal Server Addr").Style(s.Width(s.Fill))
								})
							}
						})
					})

					ui.Dynamic(func() {
						_ = app.Locale.Get()
						devs := st.DiscoveredDevs.Get()
						if len(devs) == 0 {
							ui.Box().Style(
								s.Padding(12), s.Radius(4),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(app.T("hdc.disc_no_devices")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							})
							return
						}
						srvAddr := strings.TrimSpace(st.ServerAddr.Peek())
						if srvAddr == "" {
							srvAddr = hdc.DefaultServerAddr
						}
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							for _, dItem := range devs {
								dev := dItem
								cfg := hdc.EndpointConfig{
									Scheme:     "hdc",
									Mode:       hdc.ModeServerSocket,
									ServerAddr: srvAddr,
									ConnectKey: dev.ConnectKey,
								}
								u := cfg.FormatURI()
								ui.Row().Style(
									s.Padding(8, 10), s.Radius(4), s.Gap(8),
									s.Align(s.Center), s.Justify(s.SpaceBetween),
									s.Background(s.Palette.Background),
									s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									s.Width(s.Fill),
								).Children(func() {
									ui.Column().Style(s.Gap(2), s.MinWidth(0), s.Grow(1)).Children(func() {
										ui.Text(dev.DisplayLabel()).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
										ui.Text(u).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})
									ui.Row().Style(s.Gap(6), s.Shrink(0)).Children(func() {
										SecondaryButtonSM(app.T("view.adb_screen"), func() {
											st.DiscoveryModalOpen.Set(false)
											app.OpenHDCDeviceSession(u, dev.Model, ViewModeDesktop)
										})
										ui.PrimaryButton(app.T("hdc.disc_connect_btn")).OnClick(func() {
											st.DiscoveryModalOpen.Set(false)
											app.OpenHDCDeviceSession(u, dev.Model, ViewModeVT)
										})
									})
								})
							}
						})
					})

					// Inline tconn TCP Attach Card
					ui.Column().Style(
						s.Padding(8, 10), s.Radius(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1), s.BorderColor(s.Hex(hdcAccentHex)),
						s.Gap(8), s.Width(s.Fill),
					).Children(func() {
						ui.Text(func() string { return app.T("hdc.tconn_card_title") }).
							Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(hdcAccentHex)))

						ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
							labeledFlexControl(func() string { return app.T("hdc.tconn_addr") }, func() {
								ui.TextInput(st.TConnAddr).Placeholder("192.168.1.60:55555").OnSubmit(func() {
									app.TriggerHDCTCPConnect()
								}).Label("HDC TConn Addr").Style(s.Width(s.Fill))
							})
							ui.Dynamic(func() {
								busy := st.TConnBusy.Get()
								ui.PrimaryButton(app.T("hdc.tconn_btn")).Disabled(busy).OnClick(func() {
									app.TriggerHDCTCPConnect()
								})
							})
						})

						ui.Dynamic(func() {
							msg := st.TConnResultMsg.Get()
							if msg == "" {
								return
							}
							col := s.Palette.Success
							if st.TConnResultErr.Get() {
								col = s.Palette.Danger
							}
							ui.Text(msg).Style(s.FontSize(11), s.TextColor(col))
						})
					})
				})
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
				SecondaryButtonSM(app.T("menu.new_conn"), func() {
					st.DiscoveryModalOpen.Set(false)
					app.OpenNewConnectionDialog()
					if app.DraftState != nil {
						app.DraftState.SelectCategory(FamilyDevice)
						app.DraftState.SelectedDriver.Set("hdc")
					}
				})
				ui.Button(app.T("conn.close")).OnClick(func() {
					st.DiscoveryModalOpen.Set(false)
				})
			})
		})
	})
}
