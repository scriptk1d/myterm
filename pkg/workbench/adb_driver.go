// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file adb_driver.go
 * @brief Workbench integration for the pure-Go ADB protocol driver under the independent
 *        Devices & Debug category (FamilyDevice), including live :5037 & LAN mDNS device
 *        discovery, Android 11+ 6-digit Wireless Debugging pairing, SSH jump-host bridging,
 *        and Vault bookmark persistence.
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

	"myterm/pkg/adb"
	"myterm/pkg/protocol"
)

const adbAccentHex = "#84cc16" // High-contrast Lime accent for FamilyDevice / ADB

// RegisterADBDriver registers the pure-Go ADB protocol driver with SSH jump-host resolution.
func RegisterADBDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	drv := adb.NewDriver()
	if app != nil {
		drv.SSHResolver = app.resolveADBSSHTransport
	}
	_ = reg.Register(drv)
}

func (a *AppState) resolveADBSSHTransport(ctx context.Context, cfg adb.EndpointConfig) (protocol.TransportDialer, error) {
	if a == nil {
		return nil, errors.New("adb: workbench app state unavailable")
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
		// Check if any currently connected SSH tab already matches SSHHost:SSHPort.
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
			return nil, errors.New("adb+ssh: missing SSH jump host")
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
		return nil, errors.New("adb+ssh: protocol registry unavailable")
	}
	sess, err := a.Registry.OpenURI(ctx, targetSSHURI, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
	if err != nil {
		return nil, err
	}
	sshSess, ok := sess.(*protocol.SSHSession)
	if !ok || sshSess == nil {
		_ = sess.Close()
		return nil, errors.New("adb+ssh: target session is not SSH")
	}
	return sshSess.Dialer(), nil
}

// ADBNewConnUIState holds reactive signals for the ADB form inside New Connection -> Devices
// and the standalone Device Discovery & Wireless Pairing modal.
type ADBNewConnUIState struct {
	TransportMode  *ui.Signal[string] // "daemon", "direct", "ssh"
	DaemonAddr     *ui.Signal[string]
	SelectedSerial *ui.Signal[string]
	DiscoveredDevs *ui.Signal[[]adb.DeviceInfo]
	DiscoverBusy   *ui.Signal[bool]

	DirectHost   *ui.Signal[string]
	DirectPort   *ui.Signal[string]
	DirectUseTLS *ui.Signal[bool]
	MDNSList     *ui.Signal[[]adb.WirelessEndpoint]
	MDNSBusy     *ui.Signal[bool]

	PairOpen      *ui.Signal[bool]
	PairAddr      *ui.Signal[string]
	PairCode      *ui.Signal[string]
	PairBusy      *ui.Signal[bool]
	PairResultMsg *ui.Signal[string]
	PairResultErr *ui.Signal[bool]

	SSHSourceMode *ui.Signal[string] // "saved" or "custom"
	SavedSSHID    *ui.Signal[string]
	SSHHost       *ui.Signal[string]
	SSHPort       *ui.Signal[string]
	SSHUser       *ui.Signal[string]
	SSHPass       *ui.Signal[string]

	InitialDir    *ui.Signal[string]
	PrivMode      *ui.Signal[string] // "", "su", "run-as"
	RunAsPkg      *ui.Signal[string]
	ScreenFPS     *ui.Signal[string]
	ScreenQuality *ui.Signal[string]

	RemoteSSHDevs      *ui.Signal[[]adb.DeviceInfo]
	RemoteSSHBusy      *ui.Signal[bool]
	DiscoveredApps     *ui.Signal[[]string]
	AppsBusy           *ui.Signal[bool]
	CustomRunAsOpen    *ui.Signal[bool]
	CustomDaemonOpen   *ui.Signal[bool]
	DiscoveryModalOpen *ui.Signal[bool]
	autoScanned        atomic.Bool
	opGen              atomic.Uint64
}

var adbNewConnUIStore sync.Map // map[*AppState]*ADBNewConnUIState

func (a *AppState) ensureADBNewConnUI() *ADBNewConnUIState {
	if a == nil {
		return newADBNewConnUIState()
	}
	if v, ok := adbNewConnUIStore.Load(a); ok {
		return v.(*ADBNewConnUIState)
	}
	st := newADBNewConnUIState()
	actual, _ := adbNewConnUIStore.LoadOrStore(a, st)
	return actual.(*ADBNewConnUIState)
}

func newADBNewConnUIState() *ADBNewConnUIState {
	return &ADBNewConnUIState{
		TransportMode:      ui.NewSignal("daemon"),
		DaemonAddr:         ui.NewSignal(adb.DefaultDaemonAddr),
		SelectedSerial:     ui.NewSignal(""),
		DiscoveredDevs:     ui.NewSignalFunc([]adb.DeviceInfo{}, nil),
		DiscoverBusy:       ui.NewSignal(false),
		DirectHost:         ui.NewSignal(""),
		DirectPort:         ui.NewSignal("5555"),
		DirectUseTLS:       ui.NewSignal(false),
		MDNSList:           ui.NewSignalFunc([]adb.WirelessEndpoint{}, nil),
		MDNSBusy:           ui.NewSignal(false),
		PairOpen:           ui.NewSignal(false),
		PairAddr:           ui.NewSignal(""),
		PairCode:           ui.NewSignal(""),
		PairBusy:           ui.NewSignal(false),
		PairResultMsg:      ui.NewSignal(""),
		PairResultErr:      ui.NewSignal(false),
		SSHSourceMode:      ui.NewSignal("saved"),
		SavedSSHID:         ui.NewSignal(""),
		SSHHost:            ui.NewSignal(""),
		SSHPort:            ui.NewSignal("22"),
		SSHUser:            ui.NewSignal("root"),
		SSHPass:            ui.NewSignal(""),
		InitialDir:         ui.NewSignal("/sdcard"),
		PrivMode:           ui.NewSignal(""),
		RunAsPkg:           ui.NewSignal(""),
		ScreenFPS:          ui.NewSignal("60"),
		ScreenQuality:      ui.NewSignal(adb.ScreenQualityAuto),
		RemoteSSHDevs:      ui.NewSignalFunc([]adb.DeviceInfo{}, nil),
		RemoteSSHBusy:      ui.NewSignal(false),
		DiscoveredApps:     ui.NewSignalFunc([]string{}, nil),
		AppsBusy:           ui.NewSignal(false),
		CustomRunAsOpen:    ui.NewSignal(false),
		CustomDaemonOpen:   ui.NewSignal(false),
		DiscoveryModalOpen: ui.NewSignal(false),
	}
}

func (a *AppState) resetADBNewConnUI() {
	st := a.ensureADBNewConnUI()
	st.opGen.Add(1)
	st.DiscoverBusy.Set(false)
	st.MDNSBusy.Set(false)
	st.PairBusy.Set(false)
	st.PairResultMsg.Set("")
	st.PairResultErr.Set(false)
	st.RemoteSSHBusy.Set(false)
	st.AppsBusy.Set(false)
	st.CustomRunAsOpen.Set(false)
	st.CustomDaemonOpen.Set(false)
	st.autoScanned.Store(false)
}

// OpenADBDeviceSession opens a unified 4-mode ADB session tab (Terminal | Screen | Files | Studio).
func (a *AppState) OpenADBDeviceSession(rawURI, customTitle string, initialView ViewMode) *TabSession {
	if a == nil {
		return nil
	}
	rawURI = strings.TrimSpace(rawURI)
	if rawURI == "" {
		rawURI = "adb://usb"
	}
	caps := CapabilitiesForURI(rawURI)
	mode := caps.SanitizeView(initialView)
	title := strings.TrimSpace(customTitle)
	if title == "" {
		title = DeriveDefaultConnectionTitle(ExtractURIScheme(rawURI), nil, rawURI)
	}
	return a.OpenProtocolSessionAsync(title, rawURI, ProtocolAccentHexForURI(rawURI), mode, nil, nil)
}

// TriggerADBDaemonScan scans devices attached to the configured ADB daemon (:5037) asynchronously.
func (a *AppState) TriggerADBDaemonScan() {
	if a == nil {
		return
	}
	st := a.ensureADBNewConnUI()
	gen := st.opGen.Add(1)
	srvAddr := strings.TrimSpace(st.DaemonAddr.Peek())
	if srvAddr == "" {
		srvAddr = adb.DefaultDaemonAddr
	}
	st.DiscoverBusy.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
		defer cancel()
		devs, err := adb.ListDaemonDevices(ctx, nil, srvAddr)
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.DiscoverBusy.Set(false)
			if err != nil {
				st.DiscoveredDevs.Set(nil)
				return
			}
			st.DiscoveredDevs.Set(devs)
		})
	}()
}

// TriggerADBRemoteSSHScan tunnels through the selected SSH jump host to discover remote attached Android devices.
func (a *AppState) TriggerADBRemoteSSHScan() {
	if a == nil {
		return
	}
	st := a.ensureADBNewConnUI()
	if st.RemoteSSHBusy.Peek() {
		return
	}
	var cfg adb.EndpointConfig
	cfg.Mode = adb.ModeSSHTunnel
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
		a.ToastWarn("SSH", a.TP("adb.err_ssh_required"))
		return
	}
	srvAddr := strings.TrimSpace(st.DaemonAddr.Peek())
	if srvAddr == "" {
		srvAddr = adb.DefaultDaemonAddr
	}
	gen := st.opGen.Add(1)
	st.RemoteSSHBusy.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		dialer, err := a.resolveADBSSHTransport(ctx, cfg)
		var devs []adb.DeviceInfo
		if err == nil && dialer != nil {
			devs, err = adb.ListDaemonDevices(ctx, dialer.DialContext, srvAddr)
		}
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.RemoteSSHBusy.Set(false)
			if err != nil {
				st.RemoteSSHDevs.Set(nil)
				a.ToastError("ADB SSH", err.Error())
				return
			}
			st.RemoteSSHDevs.Set(devs)
		})
	}()
}

// TriggerADBNewConnAppsScan queries installed user debuggable/third-party packages from the active local USB device.
func (a *AppState) TriggerADBNewConnAppsScan() {
	if a == nil {
		return
	}
	st := a.ensureADBNewConnUI()
	if st.AppsBusy.Peek() {
		return
	}
	srvAddr := strings.TrimSpace(st.DaemonAddr.Peek())
	if srvAddr == "" {
		srvAddr = adb.DefaultDaemonAddr
	}
	serial := strings.TrimSpace(st.SelectedSerial.Peek())
	st.AppsBusy.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		probeURI := (adb.EndpointConfig{
			Scheme:     "adb",
			Mode:       adb.ModeSmartSocket,
			ServerAddr: srvAddr,
			Serial:     serial,
		}).FormatURI()
		var names []string
		if a.Registry != nil {
			if rawSess, err := a.Registry.OpenURI(ctx, probeURI); err == nil && rawSess != nil {
				if adbSess, ok := rawSess.(*adb.Session); ok && adbSess != nil {
					if pkgs, lErr := adb.ListPackages(ctx, adbSess.Backend(), false); lErr == nil {
						for _, p := range pkgs {
							if p.PackageName != "" {
								names = append(names, p.PackageName)
							}
						}
					}
				}
				_ = rawSess.Close()
			}
		}
		a.PostUI(func() {
			st.AppsBusy.Set(false)
			st.DiscoveredApps.Set(names)
			if len(names) > 0 && strings.TrimSpace(st.RunAsPkg.Peek()) == "" {
				st.RunAsPkg.Set(names[0])
			}
		})
	}()
}

// TriggerADBMDNSScan scans LAN mDNS for Android 11+ Wireless Debugging connect & pairing endpoints.
func (a *AppState) TriggerADBMDNSScan() {
	if a == nil {
		return
	}
	st := a.ensureADBNewConnUI()
	if st.MDNSBusy.Peek() {
		return
	}
	gen := st.opGen.Add(1)
	st.MDNSBusy.Set(true)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 1200*time.Millisecond)
		defer cancel()
		eps, _ := adb.DiscoverWirelessEndpoints(ctx, 1*time.Second)
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.MDNSBusy.Set(false)
			st.MDNSList.Set(eps)
			for _, ep := range eps {
				if ep.ServiceType == adb.MDNSPairingService && strings.TrimSpace(st.PairAddr.Peek()) == "" {
					st.PairAddr.Set(ep.Addr())
					st.PairOpen.Set(true)
				} else if ep.ServiceType == adb.MDNSConnectService && strings.TrimSpace(st.DirectHost.Peek()) == "" {
					ip := ep.IP
					if ip == "" {
						ip = ep.Host
					}
					st.DirectHost.Set(ip)
					st.DirectPort.Set(strconv.Itoa(ep.Port))
					st.DirectUseTLS.Set(true)
				}
			}
		})
	}()
}

// TriggerADBWirelessPair executes pure-Go TLS 1.3 SPAKE2+ (or :5037 fallback) wireless pairing asynchronously.
func (a *AppState) TriggerADBWirelessPair() {
	if a == nil {
		return
	}
	st := a.ensureADBNewConnUI()
	if st.PairBusy.Peek() {
		return
	}
	pairAddr := strings.TrimSpace(st.PairAddr.Peek())
	pairCode := strings.TrimSpace(st.PairCode.Peek())
	if pairAddr == "" || pairCode == "" {
		st.PairResultErr.Set(true)
		st.PairResultMsg.Set(a.TP("adb.err_pair_required"))
		a.ToastWarn(a.TP("adb.pair_err_title"), a.TP("adb.err_pair_required"))
		return
	}
	gen := st.opGen.Add(1)
	srvAddr := strings.TrimSpace(st.DaemonAddr.Peek())
	st.PairBusy.Set(true)
	st.PairResultMsg.Set("")
	st.PairResultErr.Set(false)

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		msg, err := adb.PairWirelessDevice(ctx, nil, srvAddr, pairAddr, pairCode, nil)
		a.PostUI(func() {
			if st.opGen.Load() != gen {
				return
			}
			st.PairBusy.Set(false)
			if err != nil {
				st.PairResultErr.Set(true)
				st.PairResultMsg.Set(err.Error())
				a.ToastError(a.TP("adb.pair_err_title"), err.Error())
				return
			}
			st.PairResultErr.Set(false)
			st.PairResultMsg.Set(msg)
			st.PairCode.Set("")
			if hostOnly, _, sErr := net.SplitHostPort(pairAddr); sErr == nil && strings.TrimSpace(st.DirectHost.Peek()) == "" {
				st.DirectHost.Set(hostOnly)
				st.DirectUseTLS.Set(true)
			}
			a.ToastSuccess(a.TP("adb.pair_ok_title"), msg)
		})
	}()
}

// SyncADBNewConnIntoSnapshot synchronizes ADBNewConnUIState into the canonical scheme & URI preview.
func (a *AppState) SyncADBNewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) (scheme string, canonicalURI string) {
	st := a.ensureADBNewConnUI()
	tMode := st.TransportMode.Peek()

	fps := adb.DefaultScreenFPS
	if v, err := strconv.Atoi(strings.TrimSpace(st.ScreenFPS.Peek())); err == nil && v >= 1 && v <= adb.MaxScreenFPS {
		fps = v
	}
	cfg := adb.EndpointConfig{
		InitialDir:    strings.TrimSpace(st.InitialDir.Peek()),
		PrivilegeMode: strings.TrimSpace(st.PrivMode.Peek()),
		RunAsPackage:  strings.TrimSpace(st.RunAsPkg.Peek()),
		ScreenMaxFPS:  fps,
		ScreenQuality: adb.NormalizeScreenQuality(st.ScreenQuality.Peek()),
	}
	if cfg.InitialDir == "" {
		cfg.InitialDir = "/sdcard"
	}

	switch tMode {
	case "direct":
		if st.DirectUseTLS.Peek() {
			scheme = "adb+tls"
			cfg.Mode = adb.ModeDirectTLS
		} else {
			scheme = "adb+tcp"
			cfg.Mode = adb.ModeDirectTCP
		}
		cfg.Scheme = scheme
		host := strings.TrimSpace(st.DirectHost.Peek())
		portStr := strings.TrimSpace(st.DirectPort.Peek())
		if portStr == "" {
			portStr = "5555"
		}
		if host != "" {
			if _, _, err := net.SplitHostPort(host); err == nil {
				cfg.DeviceAddr = host
			} else {
				cfg.DeviceAddr = net.JoinHostPort(strings.Trim(host, "[]"), portStr)
			}
			snap["host"] = host
		} else {
			cfg.DeviceAddr = ""
			delete(snap, "host")
		}
		if p, err := strconv.Atoi(portStr); err == nil && p > 0 {
			snap["port"] = p
		}

	case "ssh":
		scheme = "adb+ssh"
		cfg.Scheme = "adb+ssh"
		cfg.Mode = adb.ModeSSHTunnel
		cfg.ServerAddr = strings.TrimSpace(st.DaemonAddr.Peek())
		cfg.Serial = strings.TrimSpace(st.SelectedSerial.Peek())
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
		if cfg.SSHHost != "" {
			snap["host"] = cfg.SSHHost
		}

	default: // "daemon"
		scheme = "adb"
		cfg.Scheme = "adb"
		cfg.Mode = adb.ModeSmartSocket
		srv := strings.TrimSpace(st.DaemonAddr.Peek())
		if srv == "" {
			srv = adb.DefaultDaemonAddr
		}
		cfg.ServerAddr = srv
		cfg.Serial = strings.TrimSpace(st.SelectedSerial.Peek())
		snap["host"] = "localhost"
		snap["port"] = 5037
	}

	if d != nil && d.SelectedScheme.Peek() != scheme {
		d.SelectedScheme.Set(scheme)
	}

	if tMode == "direct" && strings.TrimSpace(st.DirectHost.Peek()) == "" {
		return scheme, scheme + "://<device-ip>:5555"
	}
	if tMode == "ssh" && cfg.SSHHost == "" && cfg.SSHBookmarkID == "" {
		return scheme, "adb+ssh://<ssh-jump-host>:22"
	}
	return scheme, cfg.FormatURI()
}

// LoadADBBookmarkIntoDialog restores saved ADB bookmark parameters into ADBNewConnUIState for in-place editing.
func (a *AppState) LoadADBBookmarkIntoDialog(bm Bookmark) bool {
	cfg, err := adb.ParseURI(bm.URI)
	if err != nil {
		return false
	}
	st := a.ensureADBNewConnUI()
	st.InitialDir.Set(cfg.InitialDir)
	st.PrivMode.Set(cfg.PrivilegeMode)
	st.RunAsPkg.Set(cfg.RunAsPackage)
	st.ScreenFPS.Set(strconv.Itoa(cfg.ScreenMaxFPS))
	st.ScreenQuality.Set(adb.NormalizeScreenQuality(cfg.ScreenQuality))
	st.PairOpen.Set(false)
	st.PairResultMsg.Set("")

	switch cfg.Mode {
	case adb.ModeDirectTCP, adb.ModeDirectTLS:
		st.TransportMode.Set("direct")
		st.DirectUseTLS.Set(cfg.Mode == adb.ModeDirectTLS)
		if h, p, sErr := net.SplitHostPort(cfg.DeviceAddr); sErr == nil {
			st.DirectHost.Set(h)
			st.DirectPort.Set(p)
		} else {
			st.DirectHost.Set(cfg.DeviceAddr)
			st.DirectPort.Set("5555")
		}
	case adb.ModeSSHTunnel:
		st.TransportMode.Set("ssh")
		st.DaemonAddr.Set(cfg.ServerAddr)
		st.SelectedSerial.Set(cfg.Serial)
		if cfg.SSHBookmarkID != "" {
			st.SSHSourceMode.Set("saved")
			st.SavedSSHID.Set(cfg.SSHBookmarkID)
		} else {
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(cfg.SSHHost)
			if cfg.SSHPort > 0 {
				st.SSHPort.Set(strconv.Itoa(cfg.SSHPort))
			} else {
				st.SSHPort.Set("22")
			}
			st.SSHUser.Set(cfg.SSHUser)
		}
	default:
		st.TransportMode.Set("daemon")
		st.DaemonAddr.Set(cfg.ServerAddr)
		st.CustomDaemonOpen.Set(cfg.ServerAddr != "" && cfg.ServerAddr != adb.DefaultDaemonAddr)
		if strings.EqualFold(cfg.Serial, "usb") {
			st.SelectedSerial.Set("")
		} else {
			st.SelectedSerial.Set(cfg.Serial)
		}
	}
	return true
}

// RenderNewConnADBSection renders the dedicated Android ADB connection & wireless pairing form
// inside New Connection -> Devices & Debug.
func RenderNewConnADBSection(app *AppState, d *NewConnDialogState) {
	st := app.ensureADBNewConnUI()
	if st.TransportMode.Peek() == "daemon" && st.autoScanned.CompareAndSwap(false, true) {
		app.TriggerADBDaemonScan()
	}

	ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
		// 1. 3-Mode Transport Switcher: Local Daemon (:5037) | Direct Wireless / TCP | Remote SSH Jump
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := st.TransportMode.Get()
			modes := []struct {
				id  string
				key string
			}{
				{"daemon", "adb.mode_daemon"},
				{"direct", "adb.mode_direct"},
				{"ssh", "adb.mode_ssh"},
			}
			ui.Row().Style(
				s.Gap(4), s.Padding(3), s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Width(s.Fill), s.Wrap(true),
			).Children(func() {
				for _, m := range modes {
					mID := m.id
					active := curMode == mID
					bg := s.Transparent
					fg := s.Palette.TextMuted
					w := s.Regular
					if active {
						bg = s.Hex(adbAccentHex)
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

		// 2. Transport-Specific Configuration Card
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			mode := st.TransportMode.Get()

			switch mode {
			case "direct":
				renderADBDirectWirelessForm(app, st)
			case "ssh":
				renderADBSSHJumpForm(app, st)
			default:
				renderADBDaemonForm(app, st)
			}
		})

		// 3. Common Device Options: Initial Directory | Privilege Context | Screen FPS
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			priv := st.PrivMode.Get()
			ui.Column().Style(
				s.Padding(8, 10), s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					labeledFlexControl(func() string { return app.T("adb.init_dir") }, func() {
						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							ui.TextInput(st.InitialDir).Placeholder("/sdcard").Style(s.Width(s.Fill))
							curDir := strings.TrimSpace(st.InitialDir.Get())
							ui.Row().Style(s.Gap(4), s.Wrap(true)).Children(func() {
								for _, preset := range []string{"/sdcard", "/sdcard/Download", "/sdcard/DCIM", "/data/local/tmp"} {
									dirVal := preset
									GhostPillButton(dirVal, dirVal, curDir == dirVal, func() {
										st.InitialDir.Set(dirVal)
									})
								}
							})
						})
					})
					labeledFlexControl(func() string { return app.T("adb.priv_label") }, func() {
						opts := []string{"", "su", "run-as"}
						ui.SelectNamed(st.PrivMode, opts, func(v string) string {
							switch v {
							case "su":
								return app.T("adb.priv_root")
							case "run-as":
								return app.T("adb.priv_runas")
							default:
								return app.T("adb.priv_shell")
							}
						}).OnChange(func() {
							if st.PrivMode.Peek() == "run-as" && len(st.DiscoveredApps.Peek()) == 0 {
								app.TriggerADBNewConnAppsScan()
							}
						}).Style(s.Width(s.Fill))
					})
					labeledFlexControl(func() string { return app.T("adb.screen_quality") }, func() {
						qOpts := []string{adb.ScreenQualityAuto, adb.ScreenQualitySmooth, adb.ScreenQualityHD, adb.ScreenQualityUltra}
						ui.SelectNamed(st.ScreenQuality, qOpts, func(v string) string {
							switch v {
							case adb.ScreenQualitySmooth:
								return app.T("adb.qual_smooth")
							case adb.ScreenQualityHD:
								return app.T("adb.qual_hd")
							case adb.ScreenQualityUltra:
								return app.T("adb.qual_ultra")
							default:
								return app.T("adb.qual_auto")
							}
						}).Style(s.Width(s.Fill))
					})
					labeledFlexControl(func() string { return app.T("adb.screen_fps") }, func() {
						fpsOpts := []string{"30", "60", "90", "120"}
						curFPS := strings.TrimSpace(st.ScreenFPS.Peek())
						if curFPS != "" && curFPS != "30" && curFPS != "60" && curFPS != "90" && curFPS != "120" {
							fpsOpts = append([]string{curFPS}, fpsOpts...)
						}
						ui.SelectNamed(st.ScreenFPS, fpsOpts, func(v string) string { return v + " FPS" }).Style(s.Width(s.Fill))
					})
				})
				if priv == "run-as" {
					apps := st.DiscoveredApps.Get()
					customPkg := st.CustomRunAsOpen.Get()
					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
							if len(apps) > 0 && !customPkg {
								curPkg := strings.TrimSpace(st.RunAsPkg.Peek())
								choices := append([]string(nil), apps...)
								if curPkg != "" {
									seen := false
									for _, aName := range choices {
										if aName == curPkg {
											seen = true
											break
										}
									}
									if !seen {
										choices = append([]string{curPkg}, choices...)
									}
								}
								labeledFlexControl(func() string { return app.T("adb.runas_pick_app") }, func() {
									ui.Select(st.RunAsPkg, choices).Style(s.Width(s.Fill))
								})
							} else {
								labeledFlexControl(func() string { return app.T("adb.runas_pkg") }, func() {
									ui.TextInput(st.RunAsPkg).Placeholder("com.example.app").Style(s.Width(s.Fill))
								})
							}
							SecondaryButtonSM(app.T("adb.runas_load_apps"), func() {
								app.TriggerADBNewConnAppsScan()
							})
							if len(apps) > 0 {
								GhostPillButton(app.T("adb.runas_custom_toggle"), "", customPkg, func() {
									st.CustomRunAsOpen.Update(func(v bool) bool { return !v })
								})
							}
						})
					})
				}
			})
		})
	})
}

func renderADBDaemonForm(app *AppState, st *ADBNewConnUIState) {
	launchInstantUSB := func(view ViewMode) {
		_, uri := app.SyncADBNewConnIntoSnapshot(app.DraftState, protocol.ConfigMap{})
		app.resetADBNewConnUI()
		if app.DraftState != nil {
			app.DraftState.ValidationErr.Set("")
			app.DraftState.EditingBookmarkID.Set("")
		}
		app.NewConnOpen.Set(false)
		app.OpenADBDeviceSession(uri, "", view)
	}

	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		// 1. Zero-Config USB Plug & Play Instant Launch Bar (no IP/port or enumeration needed!)
		ui.Row().Style(
			s.Padding(8, 10), s.Radius(4),
			s.Background(s.Palette.Background),
			s.BorderWidth(1), s.BorderColor(s.Hex(adbAccentHex)),
			s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Wrap(true), s.Width(s.Fill),
		).Children(func() {
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(200)).Children(func() {
				ui.Icon(IconDeviceMobile).Style(s.Width(15), s.Height(15), s.TextColor(s.Hex(adbAccentHex)), s.Shrink(0))
				ui.Text(func() string { return app.T("adb.usb_plug_hint") }).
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

		// 2. Auto USB Target Chip (active by default) + Optional Multi-Phone Selector & Refresh
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			devs := st.DiscoveredDevs.Get()
			curSer := strings.TrimSpace(st.SelectedSerial.Get())
			busy := st.DiscoverBusy.Get()
			customOpen := st.CustomDaemonOpen.Get()

			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("adb.usb_auto_chip"), "adb://usb", curSer == "", func() {
					st.SelectedSerial.Set("")
				})
				for _, dv := range devs {
					dev := dv
					active := curSer == dev.Serial
					GhostPillButton(dev.DisplayLabel(), dev.Serial, active, func() {
						st.SelectedSerial.Set(dev.Serial)
					})
				}
				ui.Spacer()
				scanLbl := app.T("adb.btn_scan_devices")
				if busy {
					scanLbl = app.T("adb.scanning")
				}
				GhostPillButton(scanLbl, scanLbl, false, func() {
					app.TriggerADBDaemonScan()
				})
				GhostPillButton(app.T("adb.custom_daemon_toggle"), adb.DefaultDaemonAddr, customOpen, func() {
					st.CustomDaemonOpen.Update(func(v bool) bool { return !v })
				})
			})
		})

		// 3. Collapsed Optional Custom Daemon Address (zero manual serial typing needed)
		ui.Dynamic(func() {
			if !st.CustomDaemonOpen.Get() {
				return
			}
			ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
				labeledFlexControl(func() string { return app.T("adb.daemon_addr") }, func() {
					ui.TextInput(st.DaemonAddr).Placeholder(adb.DefaultDaemonAddr).Label("ADB Daemon Addr").Style(s.Width(s.Fill))
				})
			})
		})
	})
}

func renderADBDirectWirelessForm(app *AppState, st *ADBNewConnUIState) {
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
			labeledFlexControl(func() string { return app.T("adb.direct_host") + " *" }, func() {
				ui.TextInput(st.DirectHost).Placeholder("192.168.1.50").Style(s.Width(s.Fill))
			})
			labeledFlexControl(func() string { return app.T("adb.direct_port") }, func() {
				ui.TextInput(st.DirectPort).Placeholder("5555").Keyboard(ui.KeyboardNumber).Style(s.Width(s.Fill))
			})
			ui.Dynamic(func() {
				busy := st.MDNSBusy.Get()
				lbl := app.T("adb.btn_scan_mdns")
				if busy {
					lbl = app.T("adb.scanning")
				}
				SecondaryButtonSM(lbl, func() {
					app.TriggerADBMDNSScan()
				})
			})
		})

		ui.Row().Style(
			s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill),
			s.Padding(5, 10), s.Radius(4), s.Background(s.Palette.Background),
		).Children(func() {
			ui.Text(app.T("adb.direct_tls")).Style(s.FontSize(12))
			ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
				GhostPillButton(app.T("adb.pair_toggle"), app.TP("adb.pair_toggle"), st.PairOpen.Get(), func() {
					st.PairOpen.Update(func(v bool) bool { return !v })
				})
				ui.Switch(st.DirectUseTLS, "").Label("ADB Wireless TLS")
			})
		})

		// Discovered LAN mDNS endpoints quick chips
		ui.Dynamic(func() {
			eps := st.MDNSList.Get()
			if len(eps) == 0 {
				return
			}
			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				for _, item := range eps {
					ep := item
					tag := "[Connect] "
					if ep.ServiceType == adb.MDNSPairingService {
						tag = "[Pair] "
					}
					GhostPillButton(tag+ep.Addr(), ep.InstanceName, false, func() {
						if ep.ServiceType == adb.MDNSPairingService {
							st.PairAddr.Set(ep.Addr())
							st.PairOpen.Set(true)
						} else {
							ip := ep.IP
							if ip == "" {
								ip = ep.Host
							}
							st.DirectHost.Set(ip)
							st.DirectPort.Set(strconv.Itoa(ep.Port))
							st.DirectUseTLS.Set(true)
						}
					})
				}
			})
		})

		// Collapsible Android 11+ 6-Digit Wireless Pairing Panel
		ui.Show(func() bool { return st.PairOpen.Get() }, func() {
			renderInlineWirelessPairingCard(app, st)
		})
	})
}

func renderInlineWirelessPairingCard(app *AppState, st *ADBNewConnUIState) {
	ui.Column().Style(
		s.Padding(8, 10), s.Radius(4),
		s.Background(s.Palette.Background),
		s.BorderWidth(1), s.BorderColor(s.Hex(adbAccentHex)),
		s.Gap(8), s.Width(s.Fill),
	).Children(func() {
		ui.Text(func() string { return app.T("adb.pair_toggle") }).
			Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(adbAccentHex)))

		ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
			labeledFlexControl(func() string { return app.T("adb.pair_addr") }, func() {
				ui.TextInput(st.PairAddr).Placeholder("192.168.1.50:37123").Label("ADB Pair Addr").Style(s.Width(s.Fill))
			})
			labeledFlexControl(func() string { return app.T("adb.pair_code") }, func() {
				ui.TextInput(st.PairCode).Placeholder("123456").Keyboard(ui.KeyboardNumber).OnSubmit(func() {
					app.TriggerADBWirelessPair()
				}).Label("ADB Pair Code").Style(s.Width(s.Fill))
			})
			ui.Dynamic(func() {
				busy := st.PairBusy.Get()
				lbl := app.T("adb.pair_btn")
				if busy {
					lbl = app.T("adb.pairing_busy")
				}
				ui.PrimaryButton(lbl).Disabled(busy).OnClick(func() {
					app.TriggerADBWirelessPair()
				})
			})
		})

		ui.Dynamic(func() {
			msg := st.PairResultMsg.Get()
			if msg == "" {
				return
			}
			col := s.Palette.Success
			if st.PairResultErr.Get() {
				col = s.Palette.Danger
			}
			ui.Text(msg).Style(s.FontSize(11), s.TextColor(col))
		})
	})
}

func renderADBSSHJumpForm(app *AppState, st *ADBNewConnUIState) {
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
					ui.TextInput(st.SSHHost).Placeholder("10.0.0.10").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("device.ssh_port") }, func() {
					ui.TextInput(st.SSHPort).Placeholder("22").Keyboard(ui.KeyboardNumber).Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("device.ssh_user") }, func() {
					ui.TextInput(st.SSHUser).Placeholder("root").Style(s.Width(s.Fill))
				})
			})
		})

		// Remote Device Auto-Discovery Strip (zero manual serial typing required!)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			rDevs := st.RemoteSSHDevs.Get()
			curSer := strings.TrimSpace(st.SelectedSerial.Get())
			busy := st.RemoteSSHBusy.Get()
			ui.Row().Style(s.Gap(6), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("adb.ssh_auto_chip"), "", curSer == "", func() {
					st.SelectedSerial.Set("")
				})
				for _, dv := range rDevs {
					dev := dv
					GhostPillButton(dev.DisplayLabel(), dev.Serial, curSer == dev.Serial, func() {
						st.SelectedSerial.Set(dev.Serial)
					})
				}
				ui.Spacer()
				scanLbl := app.T("adb.btn_scan_remote_ssh")
				if busy {
					scanLbl = app.T("adb.scanning")
				}
				GhostPillButton(scanLbl, scanLbl, false, func() {
					app.TriggerADBRemoteSSHScan()
				})
			})
		})
	})
}

// OpenADBDeviceDiscoveryModal opens the standalone Android Device Discovery & Wireless Pairing modal
// accessible from Tools menu and Command Palette.
func (a *AppState) OpenADBDeviceDiscoveryModal() {
	if a == nil {
		return
	}
	st := a.ensureADBNewConnUI()
	st.PairOpen.Set(true)
	st.DiscoveryModalOpen.Set(true)
	a.TriggerADBDaemonScan()
	a.TriggerADBMDNSScan()
}

// RenderADBDeviceDiscoveryModal mounts the standalone ADB Device Discovery & Wireless Pairing modal.
func RenderADBDeviceDiscoveryModal(app *AppState) {
	if app == nil {
		return
	}
	st := app.ensureADBNewConnUI()

	ui.Watch(st.DiscoveryModalOpen.Get, func(open, was bool) {
		if was && !open {
			app.resetADBNewConnUI()
		}
	})

	ui.DialogBase(st.DiscoveryModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Width(s.Fill), s.Height(s.Fill),
			s.Align(s.Center), s.Justify(s.Center),
			s.Background(StudioModalBackdropColor()),
		)
		panel.OnClick(func() {}).Style(
			s.Width(580), s.MaxHeight(620),
			s.Padding(16, 18), s.Gap(12), s.Radius(6),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(8), s.Align(s.Center)).Children(func() {
					ui.Icon(IconDeviceMobile).Style(s.Width(16), s.Height(16), s.TextColor(s.Hex(adbAccentHex)))
					ui.Text(func() string { return app.T("adb.disc_modal_title") }).
						Style(s.FontSize(14), s.FontWeight(s.Semibold))
				})
				GhostIconButton(IconClose, app.TP("conn.close")+" (Esc)", false, func() {
					st.DiscoveryModalOpen.Set(false)
				})
			})

			ui.ScrollView().Style(s.Grow(1), s.Shrink(1), s.MinHeight(0), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(12), s.Width(s.Fill), s.Padding(2, 4)).Children(func() {
					// 1. Zero-Config USB & LAN Wireless Scan Toolbar (daemon port collapsed unless toggled)
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						customOpen := st.CustomDaemonOpen.Get()
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
								SecondaryButtonSM(app.T("adb.btn_scan_devices"), func() {
									app.TriggerADBDaemonScan()
								})
								SecondaryButtonSM(app.T("adb.btn_scan_mdns"), func() {
									app.TriggerADBMDNSScan()
								})
								ui.Spacer()
								GhostPillButton(app.T("adb.custom_daemon_toggle"), adb.DefaultDaemonAddr, customOpen, func() {
									st.CustomDaemonOpen.Update(func(v bool) bool { return !v })
								})
							})
							if customOpen {
								labeledFullWidthControl(func() string { return app.T("adb.daemon_addr") }, func() {
									ui.TextInput(st.DaemonAddr).Placeholder(adb.DefaultDaemonAddr).Label("ADB Modal Daemon Addr").Style(s.Width(s.Fill))
								})
							}
						})
					})

					// 2. Discovered Attached Devices List
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						devs := st.DiscoveredDevs.Get()
						eps := st.MDNSList.Get()
						if len(devs) == 0 && len(eps) == 0 {
							ui.Box().Style(
								s.Padding(12), s.Radius(4),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text(app.T("adb.disc_no_devices")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
							})
							return
						}
						ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
							srvAddr := strings.TrimSpace(st.DaemonAddr.Peek())
							if srvAddr == "" {
								srvAddr = adb.DefaultDaemonAddr
							}
							for _, dItem := range devs {
								dev := dItem
								cfg := adb.EndpointConfig{
									Scheme:     "adb",
									Mode:       adb.ModeSmartSocket,
									ServerAddr: srvAddr,
									Serial:     dev.Serial,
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
											app.OpenADBDeviceSession(u, dev.Model, ViewModeDesktop)
										})
										ui.PrimaryButton(app.T("adb.disc_connect_btn")).OnClick(func() {
											st.DiscoveryModalOpen.Set(false)
											app.OpenADBDeviceSession(u, dev.Model, ViewModeVT)
										})
									})
								})
							}
							for _, epItem := range eps {
								ep := epItem
								if ep.ServiceType != adb.MDNSConnectService {
									continue
								}
								u := "adb+tls://" + ep.Addr()
								ui.Row().Style(
									s.Padding(8, 10), s.Radius(4), s.Gap(8),
									s.Align(s.Center), s.Justify(s.SpaceBetween),
									s.Background(s.Palette.Background),
									s.BorderWidth(1), s.BorderColor(s.Palette.Border),
									s.Width(s.Fill),
								).Children(func() {
									ui.Column().Style(s.Gap(2), s.MinWidth(0), s.Grow(1)).Children(func() {
										ui.Text(ep.InstanceName+" ("+ep.Addr()+")").Style(s.FontSize(12), s.FontWeight(s.Semibold), s.SingleLine(true))
										ui.Text(u).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})
									ui.PrimaryButton(app.T("adb.disc_connect_btn")).OnClick(func() {
										st.DiscoveryModalOpen.Set(false)
										app.OpenADBDeviceSession(u, ep.InstanceName, ViewModeVT)
									})
								})
							}
						})
					})

					// 3. Wireless Pairing Card
					renderInlineWirelessPairingCard(app, st)
				})
			})

			ui.Row().Style(s.Justify(s.End), s.Gap(8), s.Width(s.Fill)).Children(func() {
				SecondaryButtonSM(app.T("menu.new_conn"), func() {
					st.DiscoveryModalOpen.Set(false)
					app.OpenNewConnectionDialog()
					if app.DraftState != nil {
						app.DraftState.SelectCategory(FamilyDevice)
					}
				})
				ui.Button(app.T("conn.close")).OnClick(func() {
					st.DiscoveryModalOpen.Set(false)
				})
			})
		})
	})
}
