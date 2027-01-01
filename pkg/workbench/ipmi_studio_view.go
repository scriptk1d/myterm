// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file ipmi_studio_view.go
 * @brief Out-of-Band Bare-Metal Server BMC Manager (TabKindBMC) under the Virtualization
 *        family (FamilyVirt), combining DMTF Redfish v1 management (chassis power actions,
 *        next-boot target override, UID locator LED, thermal/fan/PSU telemetry, Virtual
 *        Media ISO mount/eject, and System Event Log) with 1-Click IPMI v2.0 RMCP+
 *        Serial-Over-LAN (SOL) terminal consoles and SSH Jump Host support.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scriptk1d/nothing/dialog"
	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/ipmi"
	"myterm/pkg/protocol"
)

// TabKindBMC identifies a Main-View Out-of-Band Server BMC Manager tab.
const TabKindBMC TabKind = "bmc"

const ipmiAccentHex = "#e11d48" // Crimson Out-of-Band Server BMC accent

func ipmiPrimaryButtonSM(label string, onClick func()) {
	ui.PrimaryButton(label).OnClick(onClick).Style(s.Height(24), s.Padding(0, 10), s.FontSize(11.5))
}

// RegisterIPMIDriver registers the IPMI v2.0 RMCP+ SOL & Redfish BMC driver.
func RegisterIPMIDriver(app *AppState, reg *protocol.ProtocolRegistry) {
	if reg == nil {
		return
	}
	_ = app
	_ = reg.Register(ipmi.NewDriver())
}

func (a *AppState) resolveIPMISSHTransport(ctx context.Context, cfg ipmi.EndpointConfig) (protocol.TransportDialer, error) {
	if a == nil {
		return nil, errors.New("ipmi: workbench app state unavailable")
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
			return nil, errors.New("redfish+ssh: missing SSH jump host")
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
		return nil, errors.New("redfish+ssh: protocol registry unavailable")
	}
	sess, err := a.Registry.OpenURI(ctx, targetSSHURI, protocol.WithAuthPromptCallback(a.PromptSSHAuthChallenge))
	if err != nil {
		return nil, err
	}
	sshSess, ok := sess.(*protocol.SSHSession)
	if !ok || sshSess == nil {
		_ = sess.Close()
		return nil, errors.New("redfish+ssh: target session is not SSH")
	}
	return sshSess.Dialer(), nil
}

// --- New Connection -> Virtualization -> IPMI / Redfish Form State ---

type IPMINewConnUIState struct {
	ConnMode    *ui.Signal[string] // "bmc", "sol", "ssh"
	Host        *ui.Signal[string]
	RedfishPort *ui.Signal[string]
	IPMIPort    *ui.Signal[string]
	Username    *ui.Signal[string]
	Password    *ui.Signal[string]
	Insecure    *ui.Signal[bool]

	SSHSourceMode   *ui.Signal[string] // "saved" or "custom"
	SavedSSHID      *ui.Signal[string]
	SSHHost         *ui.Signal[string]
	SSHPort         *ui.Signal[string]
	SSHUser         *ui.Signal[string]
	CustomPortsOpen *ui.Signal[bool]
}

var ipmiNewConnUIStore sync.Map // map[*AppState]*IPMINewConnUIState

func (a *AppState) ensureIPMINewConnUI() *IPMINewConnUIState {
	if a == nil {
		return newIPMINewConnUIState()
	}
	if v, ok := ipmiNewConnUIStore.Load(a); ok {
		return v.(*IPMINewConnUIState)
	}
	st := newIPMINewConnUIState()
	actual, _ := ipmiNewConnUIStore.LoadOrStore(a, st)
	return actual.(*IPMINewConnUIState)
}

func newIPMINewConnUIState() *IPMINewConnUIState {
	return &IPMINewConnUIState{
		ConnMode:        ui.NewSignal("bmc"),
		Host:            ui.NewSignal(""),
		RedfishPort:     ui.NewSignal("443"),
		IPMIPort:        ui.NewSignal("623"),
		Username:        ui.NewSignal("ADMIN"),
		Password:        ui.NewSignal(""),
		Insecure:        ui.NewSignal(false),
		SSHSourceMode:   ui.NewSignal("saved"),
		SavedSSHID:      ui.NewSignal(""),
		SSHHost:         ui.NewSignal(""),
		SSHPort:         ui.NewSignal("22"),
		SSHUser:         ui.NewSignal("root"),
		CustomPortsOpen: ui.NewSignal(false),
	}
}

func (a *AppState) resetIPMINewConnUI() {
	st := a.ensureIPMINewConnUI()
	st.Password.Set("")
	rf := strings.TrimSpace(st.RedfishPort.Peek())
	ip := strings.TrimSpace(st.IPMIPort.Peek())
	st.CustomPortsOpen.Set((rf != "" && rf != "443") || (ip != "" && ip != "623"))
}

// SyncIPMINewConnIntoSnapshot projects IPMINewConnUIState into protocol.ConfigMap and returns (scheme, canonicalURI).
func (a *AppState) SyncIPMINewConnIntoSnapshot(d *NewConnDialogState, snap protocol.ConfigMap) (string, string) {
	_ = d
	st := a.ensureIPMINewConnUI()
	mode := st.ConnMode.Peek()
	rfPort, err := strconv.Atoi(strings.TrimSpace(st.RedfishPort.Peek()))
	if err != nil || rfPort <= 0 {
		rfPort = ipmi.DefaultRedfishPort
	}
	ipPort, err := strconv.Atoi(strings.TrimSpace(st.IPMIPort.Peek()))
	if err != nil || ipPort <= 0 {
		ipPort = ipmi.DefaultIPMIPort
	}

	cfg := ipmi.EndpointConfig{
		Host:        strings.TrimSpace(st.Host.Peek()),
		RedfishPort: rfPort,
		IPMIPort:    ipPort,
		Username:    strings.TrimSpace(st.Username.Peek()),
		Password:    st.Password.Peek(),
		InsecureTLS: st.Insecure.Peek(),
	}

	switch mode {
	case "sol":
		cfg.Scheme = "ipmi"
		cfg.OpenSOL = true
		snap["host"] = cfg.Host
		snap["port"] = ipPort

	case "ssh":
		cfg.Scheme = "redfish+ssh"
		if st.SSHSourceMode.Peek() == "saved" {
			selID := strings.TrimSpace(st.SavedSSHID.Peek())
			cfg.SSHBookmarkID = selID
			for _, bm := range a.Bookmarks.Peek() {
				if bm.ID == selID {
					if _, pCfg, pErr := protocol.ParseURI(bm.URI); pErr == nil {
						cfg.SSHHost = pCfg.String("host")
						cfg.SSHPort = pCfg.Int("port")
						cfg.SSHUser = pCfg.String("user")
					}
				}
			}
		} else {
			cfg.SSHHost = strings.TrimSpace(st.SSHHost.Peek())
			sp, _ := strconv.Atoi(strings.TrimSpace(st.SSHPort.Peek()))
			if sp <= 0 {
				sp = 22
			}
			cfg.SSHPort = sp
			cfg.SSHUser = strings.TrimSpace(st.SSHUser.Peek())
		}
		if cfg.SSHHost == "" {
			cfg.SSHHost = "localhost"
		}
		snap["host"] = cfg.Host
		snap["port"] = rfPort

	default: // "bmc"
		cfg.Scheme = "redfish"
		snap["host"] = cfg.Host
		snap["port"] = rfPort
	}

	if d != nil && d.SelectedScheme.Peek() != cfg.Scheme {
		d.SelectedScheme.Set(cfg.Scheme)
	}
	snap["ipmi_port"] = ipPort
	snap["user"] = cfg.Username
	snap["password"] = cfg.Password
	snap["insecure"] = cfg.InsecureTLS
	return cfg.Scheme, cfg.FormatURI()
}

// LoadIPMIBookmarkIntoDialog hydrates IPMINewConnUIState from a saved Bookmark for editing.
func (a *AppState) LoadIPMIBookmarkIntoDialog(bm Bookmark) bool {
	if a == nil || !ipmi.IsIPMIURI(bm.URI) {
		return false
	}
	cfg, err := ipmi.ParseURI(bm.URI)
	if err != nil {
		return false
	}
	st := a.ensureIPMINewConnUI()
	st.Host.Set(cfg.Host)
	if cfg.RedfishPort > 0 {
		st.RedfishPort.Set(strconv.Itoa(cfg.RedfishPort))
	}
	if cfg.IPMIPort > 0 {
		st.IPMIPort.Set(strconv.Itoa(cfg.IPMIPort))
	}
	if cfg.Username != "" {
		st.Username.Set(cfg.Username)
	}
	st.Password.Set(cfg.Password)
	st.Insecure.Set(cfg.InsecureTLS)
	nonStdRF := cfg.RedfishPort > 0 && cfg.RedfishPort != ipmi.DefaultRedfishPort
	nonStdIP := cfg.IPMIPort > 0 && cfg.IPMIPort != ipmi.DefaultIPMIPort
	st.CustomPortsOpen.Set(nonStdRF || nonStdIP)

	switch {
	case cfg.Scheme == "redfish+ssh":
		st.ConnMode.Set("ssh")
		if cfg.SSHBookmarkID != "" {
			st.SSHSourceMode.Set("saved")
			st.SavedSSHID.Set(cfg.SSHBookmarkID)
		} else {
			st.SSHSourceMode.Set("custom")
			st.SSHHost.Set(cfg.SSHHost)
			sp := cfg.SSHPort
			if sp <= 0 {
				sp = 22
			}
			st.SSHPort.Set(strconv.Itoa(sp))
			st.SSHUser.Set(cfg.SSHUser)
		}
	case cfg.OpenSOL || cfg.Scheme == "ipmi":
		st.ConnMode.Set("sol")
	default:
		st.ConnMode.Set("bmc")
	}
	return true
}

// RenderNewConnIPMISection renders the Out-of-Band Server BMC form inside New Connection -> Virtualization.
func RenderNewConnIPMISection(app *AppState, d *NewConnDialogState) {
	st := app.ensureIPMINewConnUI()

	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			curMode := st.ConnMode.Get()
			modes := []struct {
				id  string
				key string
			}{
				{"bmc", "ipmi.mode_bmc"},
				{"sol", "ipmi.mode_sol"},
				{"ssh", "ipmi.mode_ssh"},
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
						bg = s.Hex(ipmiAccentHex)
						fg = s.ContrastText(bg)
						w = s.Semibold
					}
					lbl := app.T(m.key)
					ui.ButtonBase().Label(lbl).OnClick(func() {
						st.ConnMode.Set(mID)
						d.ValidationErr.Set("")
					}).Style(
						s.Grow(1), s.Basis(0), s.MinWidth(115), s.Height(26), s.Padding(0, 8),
						s.Align(s.Center), s.Justify(s.Center), s.Radius(3),
						s.Background(bg), s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(11), s.FontWeight(w), s.TextColor(fg), s.SingleLine(true))
					})
				}
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			mode := st.ConnMode.Get()

			ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
				if mode == "ssh" {
					opts := app.collectPVESSHOptions()
					ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						labeledFlexControl(func() string { return app.T("adb.ssh_source") }, func() {
							ui.SelectNamed(st.SSHSourceMode, []string{"saved", "custom"}, func(v string) string {
								if v == "custom" {
									return app.T("adb.ssh_custom")
								}
								return app.T("adb.ssh_saved")
							}).Style(s.Width(s.Fill))
						})
					})
					if st.SSHSourceMode.Get() == "saved" && len(opts) > 0 {
						ids := make([]string, len(opts))
						lbls := make(map[string]string, len(opts))
						for i, o := range opts {
							ids[i] = o.ID
							lbls[o.ID] = o.Label
						}
						if st.SavedSSHID.Peek() == "" && len(ids) > 0 {
							st.SavedSSHID.Set(ids[0])
						}
						labeledFullWidthControl(func() string { return app.T("adb.ssh_target") }, func() {
							ui.SelectNamed(st.SavedSSHID, ids, func(id string) string { return lbls[id] }).Style(s.Width(s.Fill))
						})
					} else {
						ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
							labeledFlexControl(func() string { return app.T("device.ssh_host") + " *" }, func() {
								ui.TextInput(st.SSHHost).Placeholder("10.0.0.10").Label("BMC SSH Host").Style(s.Width(s.Fill))
							})
							labeledFlexControl(func() string { return app.T("device.ssh_port") }, func() {
								ui.TextInput(st.SSHPort).Placeholder("22").Keyboard(ui.KeyboardNumber).Label("BMC SSH Port").Style(s.Width(s.Fill))
							})
							labeledFlexControl(func() string { return app.T("device.ssh_user") }, func() {
								ui.TextInput(st.SSHUser).Placeholder("root").Label("BMC SSH User").Style(s.Width(s.Fill))
							})
						})
					}
				}

				RenderNewConnKeyringBar(app, d, "ipmi")

				customPorts := st.CustomPortsOpen.Get()
				ui.Row().Style(s.Gap(10), s.Align(s.End), s.Width(s.Fill)).Children(func() {
					labeledFlexControl(func() string { return app.T("ipmi.bmc_host") + " *" }, func() {
						ui.TextInput(st.Host).Placeholder("10.0.100.50").Label("BMC Host").Style(s.Width(s.Fill))
					})
					GhostPillButton(app.T("ipmi.custom_ports_toggle"), "443 / 623", customPorts, func() {
						st.CustomPortsOpen.Update(func(v bool) bool { return !v })
					})
				})

				if customPorts {
					ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						if mode != "sol" {
							labeledFlexControl(func() string { return app.T("ipmi.redfish_port") }, func() {
								ui.TextInput(st.RedfishPort).Placeholder("443").Keyboard(ui.KeyboardNumber).Label("BMC Redfish Port").Style(s.Width(s.Fill))
							})
						}
						if mode != "ssh" {
							labeledFlexControl(func() string { return app.T("ipmi.rmcp_port") }, func() {
								ui.TextInput(st.IPMIPort).Placeholder("623").Keyboard(ui.KeyboardNumber).Label("BMC IPMI Port").Style(s.Width(s.Fill))
							})
						}
					})
				}

				ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
						labeledFlexControl(func() string { return app.T("ipmi.username") }, func() {
							ui.TextInput(st.Username).Placeholder("ADMIN").Label("BMC Username").Style(s.Width(s.Fill))
						})
						labeledFlexControl(func() string { return app.T("ipmi.password") }, func() {
							ui.TextInput(st.Password).Password(true).Placeholder("BMC Password").Label("BMC Password").Style(s.Width(s.Fill))
						})
					})
					curUser := strings.TrimSpace(st.Username.Get())
					ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Wrap(true)).Children(func() {
						ui.Text(app.T("ipmi.user_presets")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						for _, uName := range []string{"ADMIN", "root", "Administrator", "admin"} {
							uVal := uName
							GhostPillButton(uVal, uVal, curUser == uVal, func() {
								st.Username.Set(uVal)
							})
						}
					})
				})

				if mode != "sol" {
					ui.Row().Style(
						s.Width(s.Fill), s.Height(30), s.Padding(0, 10),
						s.Align(s.Center), s.Justify(s.SpaceBetween),
						s.Radius(4), s.Background(s.Palette.Background),
						s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					).Children(func() {
						ui.Text(app.T("ipmi.skip_tls")).Style(s.FontSize(11.5), s.SingleLine(true))
						ui.Switch(st.Insecure, "").Label("BMC Skip TLS")
					})
				}
			})
		})
	})
}

// --- TabKindBMC Main-View Server BMC & SOL Studio ---

type BMCStudioState struct {
	mu     sync.Mutex
	client *ipmi.RedfishClient
	cfg    ipmi.EndpointConfig

	ConnExpanded *ui.Signal[bool]
	Host         *ui.Signal[string]
	RedfishPort  *ui.Signal[string]
	IPMIPort     *ui.Signal[string]
	Username     *ui.Signal[string]
	Password     *ui.Signal[string]
	Insecure     *ui.Signal[bool]

	Connected  *ui.Signal[bool]
	Connecting *ui.Signal[bool]
	ErrorText  *ui.Signal[string]
	BMCInfo    *ui.Signal[string]

	ActiveTab *ui.Signal[string] // "power", "sensors", "media_sel"
	Summary   *ui.Signal[*ipmi.BMCSummary]

	// Boot Override controls (kept independent of Summary re-renders)
	BootTarget  *ui.Signal[string] // "None", "Pxe", "Hdd", "Cd", "BiosSetup"
	BootMode    *ui.Signal[string] // "Once", "Continuous"
	bootHydrate bool

	// Virtual Media & SEL controls (mounted outside Summary.Get() so typing never jumps)
	VirtualMediaURL *ui.Signal[string]
	SELFilter       *ui.Signal[string]
	isoSrv          *http.Server
	isoLn           net.Listener

	// Non-jumping background auto-refresh
	AutoRefresh    *ui.Signal[bool]
	pollBurst      AdaptivePollBurst
	inFlight       atomic.Bool
	pendingRefresh atomic.Bool
}

var bmcStudioStore sync.Map // map[*TabSession]*BMCStudioState

func getBMCStudioForTab(tab *TabSession) *BMCStudioState {
	if tab == nil {
		return nil
	}
	if v, ok := bmcStudioStore.Load(tab); ok {
		return v.(*BMCStudioState)
	}
	st := &BMCStudioState{
		ConnExpanded:    ui.NewSignal(true),
		Host:            ui.NewSignal(""),
		RedfishPort:     ui.NewSignal("443"),
		IPMIPort:        ui.NewSignal("623"),
		Username:        ui.NewSignal("ADMIN"),
		Password:        ui.NewSignal(""),
		Insecure:        ui.NewSignal(false),
		Connected:       ui.NewSignal(false),
		Connecting:      ui.NewSignal(false),
		ErrorText:       ui.NewSignal(""),
		BMCInfo:         ui.NewSignal(""),
		ActiveTab:       ui.NewSignal("power"),
		Summary:         ui.NewSignal(&ipmi.BMCSummary{}),
		BootTarget:      ui.NewSignal("None"),
		BootMode:        ui.NewSignal("Once"),
		VirtualMediaURL: ui.NewSignal(""),
		SELFilter:       ui.NewSignal(""),
		AutoRefresh:     ui.NewSignal(true),
	}
	actual, _ := bmcStudioStore.LoadOrStore(tab, st)
	return actual.(*BMCStudioState)
}

func cleanupBMCStudioForTab(tab *TabSession) {
	if tab == nil {
		return
	}
	if v, ok := bmcStudioStore.LoadAndDelete(tab); ok {
		st := v.(*BMCStudioState)
		st.stopLocalISOStream()
		st.mu.Lock()
		cli := st.client
		st.client = nil
		st.mu.Unlock()
		if cli != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				_ = cli.Close(ctx)
			}()
		}
	}
}

func (st *BMCStudioState) stopLocalISOStream() {
	if st == nil {
		return
	}
	st.mu.Lock()
	srv := st.isoSrv
	ln := st.isoLn
	st.isoSrv = nil
	st.isoLn = nil
	st.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		_ = ln.Close()
	}
}

func resolveOutboundIPForBMC(bmcHost string) string {
	cleanHost := strings.Trim(strings.TrimSpace(bmcHost), "[]")
	if h, _, err := net.SplitHostPort(cleanHost); err == nil {
		cleanHost = strings.Trim(h, "[]")
	}
	if cleanHost == "" || cleanHost == "localhost" || cleanHost == "127.0.0.1" || cleanHost == "::1" {
		return "127.0.0.1"
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(cleanHost, "80"), 400*time.Millisecond)
	if err == nil && conn != nil {
		defer conn.Close()
		if udpAddr, ok := conn.LocalAddr().(*net.UDPAddr); ok && udpAddr.IP != nil && !udpAddr.IP.IsUnspecified() {
			return udpAddr.IP.String()
		}
	}
	return "127.0.0.1"
}

func (st *BMCStudioState) startLocalISOStreamForBMC(localISOPath string) (string, error) {
	cleanPath := strings.TrimSpace(localISOPath)
	stInfo, err := os.Stat(cleanPath)
	if err != nil || stInfo.IsDir() {
		if err != nil {
			return "", err
		}
		return "", errors.New("selected path is a directory, expected an ISO image file")
	}
	st.stopLocalISOStream()

	var tokBytes [16]byte
	if _, rErr := rand.Read(tokBytes[:]); rErr != nil {
		return "", rErr
	}
	token := hex.EncodeToString(tokBytes[:])
	baseName := filepath.Base(cleanPath)
	if baseName == "" || baseName == "." {
		baseName = "virtual-media.iso"
	}
	routePath := "/vmedia/" + token + "/" + url.PathEscape(baseName)

	bindIP := resolveOutboundIPForBMC(st.Host.Peek())
	ln, err := net.Listen("tcp", net.JoinHostPort(bindIP, "0"))
	if err != nil {
		ln, err = net.Listen("tcp", "0.0.0.0:0")
		if err != nil {
			return "", err
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc(routePath, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		f, oErr := os.Open(cleanPath)
		if oErr != nil {
			http.Error(w, "iso unavailable", http.StatusNotFound)
			return
		}
		defer f.Close()
		fi, sErr := f.Stat()
		if sErr != nil {
			http.Error(w, "iso stat failed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		http.ServeContent(w, r, baseName, fi.ModTime(), f)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	st.mu.Lock()
	st.isoSrv = srv
	st.isoLn = ln
	st.mu.Unlock()

	go func() {
		_ = srv.Serve(ln)
	}()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	return "http://" + net.JoinHostPort(bindIP, portStr) + routePath, nil
}

// OpenBMCWorkbenchTab opens or activates a Main-View TabKindBMC Server BMC Manager tab.
func (a *AppState) OpenBMCWorkbenchTab(rawURI string) *TabSession {
	if a == nil {
		return nil
	}
	rawURI = strings.TrimSpace(rawURI)
	var parsed ipmi.EndpointConfig
	hasTarget := false
	if rawURI != "" {
		if p, err := ipmi.ParseURI(rawURI); err == nil && p.Host != "" {
			p.OpenSOL = false
			if p.Scheme == "ipmi" {
				p.Scheme = "redfish"
			}
			parsed = p
			hasTarget = true
		}
	}

	if hasTarget {
		key := parsed.FormatURI()
		for _, existing := range a.Tabs.Peek() {
			if existing != nil && existing.Kind == TabKindBMC && existing.RawURI == key {
				a.ActiveTabID.Set(existing.ID)
				return existing
			}
		}
	} else {
		for _, existing := range a.Tabs.Peek() {
			if existing != nil && existing.Kind == TabKindBMC && strings.TrimSpace(existing.RawURI) == "" {
				a.ActiveTabID.Set(existing.ID)
				return existing
			}
		}
	}

	title := "Server BMC"
	sub := "Out-of-Band BMC"
	if hasTarget {
		title = "BMC · " + parsed.Host
		sub = fmt.Sprintf("%s:%d", parsed.Host, parsed.RedfishPort)
	}

	tab := a.newBlankTab(title, sub, rawURI, ipmiAccentHex, ViewModeVT)
	tab.Kind = TabKindBMC
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")

	st := getBMCStudioForTab(tab)
	if hasTarget {
		st.cfg = parsed
		st.Host.Set(parsed.Host)
		if parsed.RedfishPort > 0 {
			st.RedfishPort.Set(strconv.Itoa(parsed.RedfishPort))
		}
		if parsed.IPMIPort > 0 {
			st.IPMIPort.Set(strconv.Itoa(parsed.IPMIPort))
		}
		if parsed.Username != "" {
			st.Username.Set(parsed.Username)
		}
		st.Password.Set(parsed.Password)
		st.Insecure.Set(parsed.InsecureTLS)
	}

	a.mountTab(tab)
	if hasTarget {
		connectBMCStudioAsync(a, tab, st)
	}
	return tab
}

func buildBMCEndpointFromStudio(st *BMCStudioState) (ipmi.EndpointConfig, error) {
	cfg := st.cfg
	host := strings.TrimSpace(st.Host.Peek())
	if host == "" {
		return ipmi.EndpointConfig{}, errors.New("BMC host is empty")
	}
	rfPort, err := strconv.Atoi(strings.TrimSpace(st.RedfishPort.Peek()))
	if err != nil || rfPort <= 0 {
		rfPort = ipmi.DefaultRedfishPort
	}
	ipPort, err := strconv.Atoi(strings.TrimSpace(st.IPMIPort.Peek()))
	if err != nil || ipPort <= 0 {
		ipPort = ipmi.DefaultIPMIPort
	}
	if cfg.Scheme != "redfish+ssh" {
		cfg.Scheme = "redfish"
	}
	cfg.Host = host
	cfg.RedfishPort = rfPort
	cfg.IPMIPort = ipPort
	cfg.Username = strings.TrimSpace(st.Username.Peek())
	cfg.Password = st.Password.Peek()
	cfg.InsecureTLS = st.Insecure.Peek()
	cfg.OpenSOL = false
	return cfg, nil
}

func connectBMCStudioAsync(app *AppState, tab *TabSession, st *BMCStudioState) {
	if app == nil || tab == nil || st == nil || st.Connecting.Peek() {
		return
	}
	cfg, err := buildBMCEndpointFromStudio(st)
	if err != nil {
		st.ErrorText.Set(app.TP("ipmi.err_host_required"))
		return
	}
	st.Connecting.Set(true)
	st.ErrorText.Set("")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()

		var dial ipmi.DialFunc
		if cfg.Scheme == "redfish+ssh" {
			tr, sErr := app.resolveIPMISSHTransport(ctx, cfg)
			if sErr != nil {
				app.PostUI(func() {
					st.Connecting.Set(false)
					st.Connected.Set(false)
					st.ErrorText.Set(sErr.Error())
					app.ToastError("BMC", sErr.Error())
				})
				return
			}
			dial = func(dCtx context.Context, network, addr string) (net.Conn, error) {
				return tr.DialContext(dCtx, network, addr)
			}
		}

		cli, cErr := ipmi.NewRedfishClient(cfg, dial)
		if cErr == nil {
			cErr = cli.Login(ctx)
		}
		var sum *ipmi.BMCSummary
		if cErr == nil {
			sum, cErr = cli.FetchSummary(ctx)
		}

		app.PostUI(func() {
			st.Connecting.Set(false)
			if cErr != nil {
				if cli != nil {
					_ = cli.Close(context.Background())
				}
				st.Connected.Set(false)
				st.ErrorText.Set(cErr.Error())
				app.ToastError("BMC", cErr.Error())
				return
			}
			st.mu.Lock()
			old := st.client
			st.client = cli
			st.cfg = cfg
			st.bootHydrate = false
			st.mu.Unlock()
			if old != nil {
				go func(prev *ipmi.RedfishClient) {
					cCtx, cCancel := context.WithTimeout(context.Background(), 3*time.Second)
					defer cCancel()
					_ = prev.Close(cCtx)
				}(old)
			}

			tab.RawURI = cfg.FormatURI()
			tab.Title.Set("BMC · " + cfg.Host)
			st.Connected.Set(true)
			st.ConnExpanded.Set(false)
			st.ErrorText.Set("")
			st.BMCInfo.Set(fmt.Sprintf("%s %s · BIOS %s · BMC %s", sum.Manufacturer, sum.Model, sum.BIOSVersion, sum.BMCVersion))
			applyBMCSummaryWithoutJump(st, sum)
		})
	}()
}

// RefreshBMCStudioSilent polls Redfish hardware telemetry in the background with pendingRefresh
// coalescing so scroll positions, form inputs, and selections never jump.
func RefreshBMCStudioSilent(app *AppState, st *BMCStudioState) {
	if app == nil || st == nil || !st.Connected.Peek() {
		return
	}
	st.mu.Lock()
	cli := st.client
	st.mu.Unlock()
	if cli == nil {
		return
	}
	if !st.inFlight.CompareAndSwap(false, true) {
		st.pendingRefresh.Store(true)
		return
	}

	go func() {
		defer func() {
			st.inFlight.Store(false)
			if st.pendingRefresh.Swap(false) {
				RefreshBMCStudioSilent(app, st)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		sum, err := cli.FetchSummary(ctx)
		app.PostUI(func() {
			if err != nil {
				st.ErrorText.Set(err.Error())
				return
			}
			st.ErrorText.Set("")
			applyBMCSummaryWithoutJump(st, sum)
		})
	}()
}

func applyBMCSummaryWithoutJump(st *BMCStudioState, sum *ipmi.BMCSummary) {
	if st == nil || sum == nil {
		return
	}
	st.Summary.Set(sum)
	st.mu.Lock()
	hydrated := st.bootHydrate
	if !hydrated {
		st.bootHydrate = true
	}
	st.mu.Unlock()
	if !hydrated {
		if sum.BootTarget != "" {
			st.BootTarget.Set(sum.BootTarget)
		}
		if sum.BootEnabled == "Continuous" {
			st.BootMode.Set("Continuous")
		} else {
			st.BootMode.Set("Once")
		}
		if sum.VirtualMedia.Inserted && sum.VirtualMedia.ImageURL != "" && strings.TrimSpace(st.VirtualMediaURL.Peek()) == "" {
			st.VirtualMediaURL.Set(sum.VirtualMedia.ImageURL)
		}
	}
}

// buildSOLURIFromBMCStudio constructs an interactive IPMI v2.0 RMCP+ SOL URI inheriting BMC credentials.
func buildSOLURIFromBMCStudio(st *BMCStudioState) string {
	st.mu.Lock()
	cfg := st.cfg
	st.mu.Unlock()
	solCfg := ipmi.EndpointConfig{
		Scheme:      "ipmi",
		Host:        cfg.Host,
		IPMIPort:    cfg.IPMIPort,
		RedfishPort: cfg.RedfishPort,
		Username:    cfg.Username,
		Password:    cfg.Password,
		InsecureTLS: cfg.InsecureTLS,
		OpenSOL:     true,
	}
	if solCfg.Host == "" {
		solCfg.Host = strings.TrimSpace(st.Host.Peek())
	}
	if solCfg.IPMIPort <= 0 {
		p, _ := strconv.Atoi(strings.TrimSpace(st.IPMIPort.Peek()))
		if p <= 0 {
			p = ipmi.DefaultIPMIPort
		}
		solCfg.IPMIPort = p
	}
	return solCfg.FormatURI()
}

// RenderBMCStudioTab mounts the Main-View Out-of-Band Bare-Metal Server BMC Studio.
func RenderBMCStudioTab(app *AppState, tab *TabSession) {
	st := getBMCStudioForTab(tab)
	if st == nil {
		return
	}

	MountAdaptiveAutoRefresh(
		&st.pollBurst,
		5*time.Second,
		1500*time.Millisecond,
		func() bool {
			return st.AutoRefresh.Peek() &&
				st.Connected.Peek() &&
				app.IsTabCurrentlyVisiblePeek(tab) &&
				!app.HasBlockingModalOpenPeek()
		},
		func() {
			RefreshBMCStudioSilent(app, st)
		},
	)

	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill), s.Grow(1),
		s.Background(s.Palette.Background),
	).Children(func() {
		// 1. Top BMC Header Bar (Subtabs, 1-Click SOL Serial Console, Auto-Refresh)
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			connected := st.Connected.Get()
			curTab := st.ActiveTab.Get()

			ui.Row().Style(
				s.Width(s.Fill), s.MinHeight(36),
				s.Padding(4, 12), s.Gap(8),
				s.Align(s.Center), s.Wrap(true),
				s.Background(s.Palette.Surface),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Icon(IconServer).Style(s.Width(15), s.Height(15), s.TextColor(s.Hex(ipmiAccentHex)), s.Shrink(0))
				tabs := []struct {
					id  string
					key string
				}{
					{"power", "ipmi.tab_power"},
					{"sensors", "ipmi.tab_sensors"},
					{"media_sel", "ipmi.tab_media_sel"},
				}
				for _, tb := range tabs {
					tid := tb.id
					lbl := app.T(tb.key)
					GhostPillButton(lbl, lbl, curTab == tid, func() {
						st.ActiveTab.Set(tid)
					})
				}

				ui.Spacer()
				if connected {
					ipmiPrimaryButtonSM(app.T("ipmi.btn_open_sol"), func() {
						solURI := buildSOLURIFromBMCStudio(st)
						host := strings.TrimSpace(st.Host.Peek())
						app.OpenProtocolSessionAsync("SOL · "+host, solURI, ipmiAccentHex, ViewModeVT, nil, nil)
					})
				}
				GhostPillButton("Conn", st.BMCInfo.Get(), st.ConnExpanded.Get(), func() {
					st.ConnExpanded.Update(func(v bool) bool { return !v })
				})
				RenderVirtAutoRefreshToggle(app, st.AutoRefresh, s.Hex(ipmiAccentHex), func() {
					RefreshBMCStudioSilent(app, st)
				})
				SecondaryButtonSM(app.T("adb.btn_refresh"), func() {
					st.pollBurst.Trigger(10 * time.Second)
					RefreshBMCStudioSilent(app, st)
				})
			})
		})

		// 2. Collapsible Inline BMC Credentials Bar
		ui.Show(func() bool { return st.ConnExpanded.Get() || !st.Connected.Get() }, func() {
			renderBMCInlineConnCard(app, tab, st)
		})

		// 3. Error Banner
		ui.Show(func() bool { return st.ErrorText.Get() != "" }, func() {
			ui.Row().Style(
				s.Width(s.Fill), s.Padding(6, 12),
				s.Background(s.RGBA(239, 68, 68, 0.14)),
				s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Danger),
			).Children(func() {
				ui.Text(st.ErrorText).Style(s.FontSize(11.5), s.TextColor(s.Palette.Danger))
			})
		})

		// 4. Persistent 4-KPI Server Hardware Strip
		ui.Show(func() bool { return st.Connected.Get() }, func() {
			renderBMCKPISummaryStrip(app, st)
		})

		// 5. Subtab Viewports
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "power" }, func() {
			renderBMCPowerBootSubtab(app, st)
		})
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "sensors" }, func() {
			renderBMCSensorsSubtab(app, st)
		})
		ui.Show(func() bool { return st.Connected.Get() && st.ActiveTab.Get() == "media_sel" }, func() {
			renderBMCMediaSELSubtab(app, st)
		})
	})
}

func renderBMCInlineConnCard(app *AppState, tab *TabSession, st *BMCStudioState) {
	ui.Column().Style(
		s.Width(s.Fill), s.Padding(10, 14), s.Gap(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
				ui.Checkbox(st.Insecure, app.T("ipmi.skip_tls"))
				ui.Spacer()
				if st.Connected.Get() {
					SecondaryButtonSM(app.T("ipmi.btn_disconnect"), func() {
						st.mu.Lock()
						cli := st.client
						st.client = nil
						st.mu.Unlock()
						if cli != nil {
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
								defer cancel()
								_ = cli.Close(ctx)
							}()
						}
						st.Connected.Set(false)
					})
				}
				ui.PrimaryButton(app.T("ipmi.btn_connect")).Disabled(st.Connecting.Get()).OnClick(func() {
					connectBMCStudioAsync(app, tab, st)
				})
			})
		})

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
				labeledFlexControl(func() string { return app.T("ipmi.bmc_host") }, func() {
					ui.TextInput(st.Host).Placeholder("10.0.100.50").Label("Studio BMC Host").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("ipmi.redfish_port") }, func() {
					ui.TextInput(st.RedfishPort).Placeholder("443").Keyboard(ui.KeyboardNumber).Label("Studio Redfish Port").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("ipmi.rmcp_port") }, func() {
					ui.TextInput(st.IPMIPort).Placeholder("623").Keyboard(ui.KeyboardNumber).Label("Studio IPMI Port").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("ipmi.username") }, func() {
					ui.TextInput(st.Username).Placeholder("ADMIN").Label("Studio BMC Username").Style(s.Width(s.Fill))
				})
				labeledFlexControl(func() string { return app.T("ipmi.password") }, func() {
					ui.TextInput(st.Password).Password(true).Placeholder("Password").Label("Studio BMC Password").Style(s.Width(s.Fill))
				})
			})
		})
	})
}

func renderBMCKPICard(title, val, sub, valHex string) {
	ui.Column().Style(
		s.Grow(1), s.Basis(0), s.MinWidth(170),
		s.Padding(10, 12), s.Radius(4),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Gap(3),
	).Children(func() {
		ui.Text(title).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		col := s.Palette.Text
		if valHex != "" {
			col = s.Hex(valHex)
		}
		ui.Text(val).Style(s.Font("monospace"), s.FontSize(15), s.FontWeight(s.Bold), s.TextColor(col), s.SingleLine(true))
		ui.Text(sub).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
	})
}

func renderBMCKPISummaryStrip(app *AppState, st *BMCStudioState) {
	ui.Dynamic(func() {
		_ = app.Locale.Get()
		sum := st.Summary.Get()
		if sum == nil {
			return
		}
		isOn := strings.EqualFold(sum.PowerState, "On")
		pwrLbl := app.T("ipmi.power_off")
		pwrCol := "#94a3b8"
		if isOn {
			pwrLbl = app.T("ipmi.power_on")
			pwrCol = "#22c55e"
		}

		hlthCol := "#22c55e"
		if strings.EqualFold(sum.HealthStatus, "Warning") {
			hlthCol = "#f59e0b"
		} else if strings.EqualFold(sum.HealthStatus, "Critical") {
			hlthCol = "#ef4444"
		}

		wattsVal := fmt.Sprintf("%d W", sum.PowerWatts)
		wattsSub := fmt.Sprintf("Cap %d W", sum.PowerCapWatts)
		if sum.PowerCapWatts <= 0 {
			wattsSub = "PSU Active"
		}

		ui.Row().Style(
			s.Padding(10, 14), s.Gap(10), s.Wrap(true), s.Width(s.Fill),
			s.Background(s.Palette.Background),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			renderBMCKPICard(app.T("ipmi.kpi_power"), pwrLbl, fmt.Sprintf("Boot: %s (%s)", sum.BootTarget, sum.BootEnabled), pwrCol)
			renderBMCKPICard(app.T("ipmi.kpi_health"), sum.HealthStatus, fmt.Sprintf("%d Temp · %d Fan", len(sum.Temperatures), len(sum.Fans)), hlthCol)
			renderBMCKPICard(app.T("ipmi.kpi_watts"), wattsVal, wattsSub, "")
			renderBMCKPICard(app.T("ipmi.kpi_system"), fmt.Sprintf("%d CPU · %d GiB", sum.CPUCount, sum.MemoryGiB), fmt.Sprintf("%s %s", sum.Manufacturer, sum.Model), "")
		})
	})
}

func triggerBMCPowerAction(app *AppState, st *BMCStudioState, resetType, humanLabel string, dangerous bool) {
	st.mu.Lock()
	cli := st.client
	host := st.cfg.Host
	st.mu.Unlock()
	if cli == nil {
		return
	}

	execFn := func() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			err := cli.ResetSystem(ctx, resetType)
			app.PostUI(func() {
				if err != nil {
					app.ToastError("BMC", err.Error())
					return
				}
				app.ToastSuccess("BMC", fmt.Sprintf(app.TP("ipmi.pwr_action_ok_fmt"), humanLabel))
				st.pollBurst.Trigger(12 * time.Second)
				RefreshBMCStudioSilent(app, st)
			})
		}()
	}

	if !dangerous {
		execFn()
		return
	}

	app.RequestConfirmDialog(ConfirmRequest{
		Title:        app.TP("ipmi.confirm_pwr_title"),
		Message:      fmt.Sprintf(app.TP("ipmi.confirm_pwr_msg_fmt"), host, humanLabel),
		Severity:     dialog.SeverityDanger,
		ConfirmLabel: humanLabel,
		OnConfirm:    execFn,
	})
}

func renderBMCPowerBootSubtab(app *AppState, st *BMCStudioState) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(14, 16), s.Gap(12), s.Width(s.Fill)).Children(func() {
			// 1. Chassis Power Control Card
			ui.Column().Style(
				s.Padding(12, 14), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(10), s.Width(s.Fill),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.Text(app.T("ipmi.sec_power_ctrl")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)))
					ui.Row().Style(s.Gap(8), s.Wrap(true), s.Align(s.Center)).Children(func() {
						ipmiPrimaryButtonSM(app.T("ipmi.btn_pwr_on"), func() {
							triggerBMCPowerAction(app, st, "On", app.TP("ipmi.btn_pwr_on"), false)
						})
						SecondaryButtonSM(app.T("ipmi.btn_pwr_graceful"), func() {
							triggerBMCPowerAction(app, st, "GracefulShutdown", app.TP("ipmi.btn_pwr_graceful"), true)
						})
						SecondaryButtonSM(app.T("ipmi.btn_pwr_cycle"), func() {
							triggerBMCPowerAction(app, st, "PowerCycle", app.TP("ipmi.btn_pwr_cycle"), true)
						})
						SecondaryButtonSM(app.T("ipmi.btn_pwr_reset"), func() {
							triggerBMCPowerAction(app, st, "ForceRestart", app.TP("ipmi.btn_pwr_reset"), true)
						})
						DangerButtonSM(app.T("ipmi.btn_pwr_force_off"), func() {
							triggerBMCPowerAction(app, st, "ForceOff", app.TP("ipmi.btn_pwr_force_off"), true)
						})
					})
				})
			})

			// 2. Next-Boot Target Override Card
			ui.Column().Style(
				s.Padding(12, 14), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(10), s.Width(s.Fill),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.Text(app.T("ipmi.sec_boot")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)))
					ui.Row().Style(s.Gap(10), s.Align(s.End), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						labeledFlexControl(func() string { return app.T("ipmi.boot_target") }, func() {
							ui.SelectNamed(st.BootTarget, []string{"None", "Pxe", "Hdd", "Cd", "BiosSetup"}, func(v string) string {
								switch v {
								case "Pxe":
									return app.T("ipmi.boot_pxe")
								case "Hdd":
									return app.T("ipmi.boot_hdd")
								case "Cd":
									return app.T("ipmi.boot_cd")
								case "BiosSetup":
									return app.T("ipmi.boot_bios")
								default:
									return app.T("ipmi.boot_none")
								}
							}).Style(s.Width(s.Fill))
						})
						labeledFlexControl(func() string { return app.T("ipmi.boot_mode") }, func() {
							ui.SelectNamed(st.BootMode, []string{"Once", "Continuous"}, func(v string) string {
								if v == "Continuous" {
									return app.T("ipmi.boot_continuous")
								}
								return app.T("ipmi.boot_once")
							}).Style(s.Width(s.Fill))
						})
						ipmiPrimaryButtonSM(app.T("ipmi.btn_apply_boot"), func() {
							st.mu.Lock()
							cli := st.client
							st.mu.Unlock()
							if cli == nil {
								return
							}
							tgt := st.BootTarget.Peek()
							en := st.BootMode.Peek()
							if tgt == "None" {
								en = "Disabled"
							}
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
								defer cancel()
								err := cli.SetBootOverride(ctx, tgt, en)
								app.PostUI(func() {
									if err != nil {
										app.ToastError("BMC", err.Error())
										return
									}
									app.ToastSuccess("BMC", app.TP("ipmi.boot_applied"))
									st.pollBurst.Trigger(10 * time.Second)
									RefreshBMCStudioSilent(app, st)
								})
							}()
						})
					})
				})
			})

			// 3. Hardware Identity & UID Locator LED Card
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				sum := st.Summary.Get()
				if sum == nil {
					return
				}
				ui.Column().Style(
					s.Padding(12, 14), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(8), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("ipmi.sec_identity")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)))
					renderBMCInfoRow(app.T("ipmi.lbl_vendor_model"), fmt.Sprintf("%s %s", sum.Manufacturer, sum.Model))
					renderBMCInfoRow(app.T("ipmi.lbl_serial"), sum.SerialNumber)
					renderBMCInfoRow(app.T("ipmi.lbl_hostname"), sum.Hostname)
					renderBMCInfoRow(app.T("ipmi.lbl_bios_bmc"), fmt.Sprintf("BIOS %s  /  BMC %s", sum.BIOSVersion, sum.BMCVersion))
					renderBMCInfoRow(app.T("ipmi.lbl_cpu_ram"), fmt.Sprintf("%d x %s  ·  %d GiB ECC RAM", sum.CPUCount, sum.CPUModel, sum.MemoryGiB))

					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Padding(4, 0, 0, 0), s.Wrap(true)).Children(func() {
						ui.Text(app.T("ipmi.lbl_uid_led")+":").Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
						for _, ledOpt := range []struct {
							val string
							key string
						}{
							{"Off", "ipmi.led_off"},
							{"Blinking", "ipmi.led_blinking"},
							{"Lit", "ipmi.led_lit"},
						} {
							lv := ledOpt.val
							lbl := app.T(ledOpt.key)
							GhostPillButton(lbl, lbl, strings.EqualFold(sum.IndicatorLED, lv), func() {
								st.mu.Lock()
								cli := st.client
								st.mu.Unlock()
								if cli == nil {
									return
								}
								go func() {
									ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
									defer cancel()
									err := cli.SetIndicatorLED(ctx, lv)
									app.PostUI(func() {
										if err != nil {
											app.ToastError("UID LED", err.Error())
											return
										}
										st.pollBurst.Trigger(8 * time.Second)
										RefreshBMCStudioSilent(app, st)
									})
								}()
							})
						}
					})
				})
			})
		})
	})
}

func renderBMCInfoRow(label, value string) {
	ui.Row().Style(
		s.Width(s.Fill), s.Padding(4, 0),
		s.Align(s.Center), s.Justify(s.SpaceBetween),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
		ui.Text(value).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold))
	})
}

func renderBMCSensorsSubtab(app *AppState, st *BMCStudioState) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			sum := st.Summary.Get()
			if sum == nil {
				return
			}
			ui.Column().Style(s.Padding(14, 16), s.Gap(12), s.Width(s.Fill)).Children(func() {
				// 1. Temperature Sensors Card
				ui.Column().Style(
					s.Padding(12, 14), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(6), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("ipmi.sec_temps")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)))
					for _, tp := range sum.Temperatures {
						col := "#22c55e"
						if tp.UpperCritC > 0 && tp.ReadingCelsius >= tp.UpperCritC*0.85 {
							col = "#f59e0b"
						}
						if !strings.EqualFold(tp.Status, "OK") || (tp.UpperCritC > 0 && tp.ReadingCelsius >= tp.UpperCritC) {
							col = "#ef4444"
						}
						ui.Row().Style(
							s.Padding(6, 10), s.Radius(4), s.Gap(10),
							s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Width(s.Fill),
						).Children(func() {
							ui.Text(tp.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.MinWidth(180))
							ui.Text(fmt.Sprintf("%.1f °C", tp.ReadingCelsius)).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold), s.TextColor(s.Hex(col)))
							critTxt := "-"
							if tp.UpperCritC > 0 {
								critTxt = fmt.Sprintf("%s: %.0f °C", app.T("ipmi.col_threshold"), tp.UpperCritC)
							}
							ui.Text(critTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted))
							ui.Text(tp.Status).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex(col)))
						})
					}
				})

				// 2. Cooling Fans Card
				ui.Column().Style(
					s.Padding(12, 14), s.Radius(4),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1), s.BorderColor(s.Palette.Border),
					s.Gap(6), s.Width(s.Fill),
				).Children(func() {
					ui.Text(app.T("ipmi.sec_fans")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)))
					for _, fn := range sum.Fans {
						col := "#22c55e"
						if !strings.EqualFold(fn.Status, "OK") {
							col = "#ef4444"
						}
						ui.Row().Style(
							s.Padding(6, 10), s.Radius(4), s.Gap(10),
							s.Align(s.Center), s.Justify(s.SpaceBetween),
							s.Background(s.Palette.Background),
							s.BorderWidth(1), s.BorderColor(s.Palette.Border),
							s.Width(s.Fill),
						).Children(func() {
							ui.Text(fn.Name).Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.MinWidth(180))
							ui.Text(fmt.Sprintf("%d RPM", fn.ReadingRPM)).Style(s.Font("monospace"), s.FontSize(12), s.FontWeight(s.Bold))
							ui.Text(fn.Status).Style(s.Font("monospace"), s.FontSize(11), s.FontWeight(s.Bold), s.TextColor(s.Hex(col)))
						})
					}
				})
			})
		})
	})
}

func isValidVirtualMediaURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "nfs", "smb", "cifs":
		return true
	default:
		return false
	}
}

func renderBMCMediaSELSubtab(app *AppState, st *BMCStudioState) {
	ui.ScrollView().Style(s.Width(s.Fill), s.Height(s.Fill), s.Grow(1)).Children(func() {
		ui.Column().Style(s.Padding(14, 16), s.Gap(12), s.Width(s.Fill)).Children(func() {
			// 1. Virtual Media ISO Mount / Eject Card (TextInput stays outside Summary.Get()!)
			ui.Column().Style(
				s.Padding(12, 14), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					sum := st.Summary.Get()
					ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(12), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("ipmi.sec_vmedia")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)), s.SingleLine(true), s.Shrink(0))
						statusTxt := app.T("ipmi.vmedia_empty")
						statusCol := s.Palette.TextMuted
						if sum != nil && sum.VirtualMedia.Inserted {
							statusTxt = "CD1: " + sum.VirtualMedia.ImageURL
							statusCol = s.Hex("#22c55e")
						}
						ui.Box().Style(s.MinWidth(0), s.Shrink(1)).Children(func() {
							ui.Text(statusTxt).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(statusCol), s.SingleLine(true))
						})
					})
				})

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					mountRemoteISO := func(isoURL string) {
						isoURL = strings.TrimSpace(isoURL)
						if !isValidVirtualMediaURL(isoURL) {
							st.ErrorText.Set(app.TP("ipmi.err_iso_required"))
							app.ToastError("Virtual Media", app.TP("ipmi.err_iso_required"))
							return
						}
						st.ErrorText.Set("")
						st.mu.Lock()
						cli := st.client
						st.mu.Unlock()
						if cli == nil {
							return
						}
						go func() {
							ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
							defer cancel()
							err := cli.InsertVirtualMedia(ctx, isoURL)
							app.PostUI(func() {
								if err != nil {
									st.ErrorText.Set(err.Error())
									app.ToastError("Virtual Media", err.Error())
									return
								}
								app.ToastSuccess("Virtual Media", app.TP("ipmi.vmedia_mounted"))
								st.pollBurst.Trigger(10 * time.Second)
								RefreshBMCStudioSilent(app, st)
							})
						}()
					}
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Wrap(true), s.Width(s.Fill)).Children(func() {
						ui.TextInput(st.VirtualMediaURL).
							Placeholder(app.T("ipmi.vmedia_url_ph")).
							Label("Virtual Media ISO URL").
							Style(s.Grow(1), s.MinWidth(220))
						SecondaryButtonSM(app.T("ipmi.btn_pick_local_iso"), func() {
							defDir := ""
							if home, err := os.UserHomeDir(); err == nil {
								defDir = home
							}
							app.OpenVisualFilePicker(PickerOpenFile, app.TP("ipmi.btn_pick_local_iso"), defDir, []string{".iso", ".img"}, func(chosen string) {
								hostedURL, hErr := st.startLocalISOStreamForBMC(chosen)
								if hErr != nil {
									app.ToastError("Virtual Media", hErr.Error())
									return
								}
								st.VirtualMediaURL.Set(hostedURL)
								app.ToastInfo("Virtual Media", fmt.Sprintf(app.TP("ipmi.vmedia_local_hosted"), filepath.Base(chosen)))
								mountRemoteISO(hostedURL)
							})
						})
						ipmiPrimaryButtonSM(app.T("ipmi.btn_mount_iso"), func() {
							mountRemoteISO(st.VirtualMediaURL.Peek())
						})
						SecondaryButtonSM(app.T("ipmi.btn_eject_iso"), func() {
							st.mu.Lock()
							cli := st.client
							st.mu.Unlock()
							if cli == nil {
								st.stopLocalISOStream()
								return
							}
							go func() {
								ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
								defer cancel()
								err := cli.EjectVirtualMedia(ctx)
								st.stopLocalISOStream()
								app.PostUI(func() {
									if err != nil {
										app.ToastError("Virtual Media", err.Error())
										return
									}
									app.ToastSuccess("Virtual Media", app.TP("ipmi.vmedia_ejected"))
									st.pollBurst.Trigger(10 * time.Second)
									RefreshBMCStudioSilent(app, st)
								})
							}()
						})
					})
				})
			})

			// 2. System Event Log (SEL) Card
			ui.Column().Style(
				s.Padding(12, 14), s.Radius(4),
				s.Background(s.Palette.Surface),
				s.BorderWidth(1), s.BorderColor(s.Palette.Border),
				s.Gap(8), s.Width(s.Fill),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("ipmi.sec_sel")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Hex(ipmiAccentHex)))
						ui.TextInput(st.SELFilter).
							Placeholder(app.T("ipmi.sel_filter_ph")).
							Label("SEL Event Filter").
							Style(s.Grow(1))
						DangerButtonSM(app.T("ipmi.btn_clear_sel"), func() {
							st.mu.Lock()
							cli := st.client
							st.mu.Unlock()
							if cli == nil {
								return
							}
							app.RequestConfirmDialog(ConfirmRequest{
								Title:        app.TP("ipmi.confirm_sel_title"),
								Message:      app.TP("ipmi.confirm_sel_msg"),
								Severity:     dialog.SeverityDanger,
								ConfirmLabel: app.TP("ipmi.btn_clear_sel"),
								OnConfirm: func() {
									go func() {
										ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
										defer cancel()
										err := cli.ClearSEL(ctx)
										app.PostUI(func() {
											if err != nil {
												app.ToastError("SEL", err.Error())
												return
											}
											app.ToastSuccess("SEL", app.TP("ipmi.sel_cleared"))
											st.pollBurst.Trigger(10 * time.Second)
											RefreshBMCStudioSilent(app, st)
										})
									}()
								},
							})
						})
					})
				})

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					sum := st.Summary.Get()
					q := strings.ToLower(strings.TrimSpace(st.SELFilter.Get()))
					if sum == nil || len(sum.SELEntries) == 0 {
						ui.Text(app.T("ipmi.sel_empty")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Padding(6, 0))
						return
					}
					ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
						for _, entry := range sum.SELEntries {
							if q != "" && !strings.Contains(strings.ToLower(entry.Message), q) && !strings.Contains(strings.ToLower(entry.Severity), q) {
								continue
							}
							sevCol := "#22c55e"
							if strings.EqualFold(entry.Severity, "Warning") {
								sevCol = "#f59e0b"
							} else if strings.EqualFold(entry.Severity, "Critical") {
								sevCol = "#ef4444"
							}
							ui.Row().Style(
								s.Padding(6, 10), s.Radius(4), s.Gap(10),
								s.Align(s.Center),
								s.Background(s.Palette.Background),
								s.BorderWidth(1), s.BorderColor(s.Palette.Border),
								s.Width(s.Fill),
							).Children(func() {
								ui.Text("#"+entry.ID).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								ui.Text(entry.Created).Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
								ui.Text("["+entry.Severity+"]").Style(s.Font("monospace"), s.FontSize(10.5), s.FontWeight(s.Bold), s.TextColor(s.Hex(sevCol)), s.Shrink(0))
								ui.Text(entry.Message).Style(s.Font("monospace"), s.FontSize(11.5), s.Grow(1))
							})
						}
					})
				})
			})
		})
	})
}
