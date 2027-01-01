// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file mydesk_view.go
 * @brief Workbench controller & overflow-proof UI card for the built-in `MyDesk` E2EE Remote Control Host Server,
 *        Zero-Trust Public NAT Relay Hub (`RelayServer`), and 1-Click Remote `myterm` Quick-Connect Client (`mydesk://`).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
	"myterm/pkg/webshare"
)

// MyDeskUIState holds reactive state for the MyDesk E2EE Remote Control Host, Public Relay Hub, and Quick-Connect Client.
type MyDeskUIState struct {
	// Host Server Controls
	DeviceID          *ui.Signal[string]
	AccessPassword    *ui.Signal[string]
	BindAddr          *ui.Signal[string]
	SourceDisplay     *ui.Signal[string]
	QualityMode       *ui.Signal[string]
	TargetFPS         *ui.Signal[int]
	AllowInput        *ui.Signal[bool]
	AllowFiles        *ui.Signal[bool]
	AllowShell        *ui.Signal[bool]
	RequireApproval   *ui.Signal[bool]
	AllowMultiViewers *ui.Signal[bool]
	PreferUDPP2P      *ui.Signal[bool]
	SharedRootDir     *ui.Signal[string]
	RelayAddr         *ui.Signal[string]
	RelayToken        *ui.Signal[string]

	Running              *ui.Signal[bool]
	Authorizing          *ui.Signal[bool]
	AttachedOwner        *ui.Signal[bool]
	AttachedOwnerKind    *ui.Signal[string]
	AttachedPhase        *ui.Signal[string]
	AllowViewOnlyDowngrd *ui.Signal[bool]
	WaylandRestoreToken  string
	DirectURI        *ui.Signal[string]
	RelayURI         *ui.Signal[string]
	RelayConnected   *ui.Signal[bool]
	RelayError       *ui.Signal[string]
	StatsBadge       *ui.Signal[string]
	ErrorText        *ui.Signal[string]
	PendingApprovals *ui.Signal[[]mydesk.PendingApproval]
	ConnectedViewers *ui.Signal[[]mydesk.ViewerSnapshot]

	// Built-in Self-Hosted Public NAT Relay Hub
	HubSectionOpen *ui.Signal[bool]
	HubBindAddr    *ui.Signal[string]
	HubToken       *ui.Signal[string]
	HubRunning     *ui.Signal[bool]
	HubListenAddr  *ui.Signal[string]
	HubStatsBadge  *ui.Signal[string]

	// Network Interface Selection, Host Elevation & LAN / Subnet Service Discovery
	SelectedNIC         *ui.Signal[string]
	AvailableNICs       *ui.Signal[[]mydesk.NetworkInterfaceOption]
	LANSubnetTarget     *ui.Signal[string]
	LANScanError        *ui.Signal[string]
	DiscoveredLANPeers  *ui.Signal[[]mydesk.LANPeer]
	LANScanning         *ui.Signal[bool]
	DiscoveryPort       int
	ProcessElevated     *ui.Signal[bool]
	UACHelperActive     *ui.Signal[bool]
	AutoConsoleHandoff  *ui.Signal[bool]
	WinServiceInstalled *ui.Signal[bool]
	WinServiceRunning   *ui.Signal[bool]
	MacScreenGranted    *ui.Signal[bool]
	MacAccessGranted    *ui.Signal[bool]

	// 1-Click Client Quick-Connect & Protocol Diagnostic Verbosity (0..3 -> OFF / -v / -vv / -vvv)
	RemoteTarget   *ui.Signal[string]
	RemotePassword *ui.Signal[string]
	RemoteViewOnly *ui.Signal[bool]
	DebugLevel     *ui.Signal[int]
	RelayMgr       *MyDeskRelayMgrState

	pollMu        sync.Mutex
	pollStop      chan struct{}
	lifecycleMu   sync.Mutex
	startEpoch    atomic.Uint64
	lanScanMu     sync.Mutex
	lanScanCancel context.CancelFunc
	lanScanSeq    atomic.Uint64
	nicsProbed    sync.Once
	indOnce       sync.Once
	indCtrl       *myDeskIndicatorController
	attachedSock  string
	embeddedIPC   *mydesk.ControlIPCServer
}

// NewMyDeskUIState initializes Zero-Trust least-privilege defaults for the MyDesk Remote Control card:
// incoming clients are untrusted by default (`RequireApproval=true`, `AllowInput=false`, `AllowFiles=false`, `AllowShell=false`,
// and `SharedRootDir` confined to an isolated sandbox directory rather than user home).
func NewMyDeskUIState() *MyDeskUIState {
	winSvc := mydesk.QueryMyDeskWindowsServiceStatus()
	macPerm := mydesk.QueryMacPermissionStatus()
	return &MyDeskUIState{
		DeviceID:          ui.NewSignal(mydesk.HardwareBoundDeviceID()),
		AccessPassword:    ui.NewSignal(mydesk.GenerateAccessPassword()),
		BindAddr:          ui.NewSignal(fmt.Sprintf("0.0.0.0:%d", mydesk.DefaultDirectPort)),
		SourceDisplay:     ui.NewSignal("screen:primary"),
		QualityMode:       ui.NewSignal("auto"),
		TargetFPS:         ui.NewSignal(60),
		AllowInput:        ui.NewSignal(false),
		AllowFiles:        ui.NewSignal(false),
		AllowShell:        ui.NewSignal(false),
		RequireApproval:   ui.NewSignal(true),
		AllowMultiViewers: ui.NewSignal(false),
		PreferUDPP2P:      ui.NewSignal(true),
		SharedRootDir:     ui.NewSignal(""),
		RelayAddr:         ui.NewSignal(""),
		RelayToken:        ui.NewSignal(""),
		Running:              ui.NewSignal(false),
		Authorizing:          ui.NewSignal(false),
		AttachedOwner:        ui.NewSignal(false),
		AttachedOwnerKind:    ui.NewSignal(""),
		AttachedPhase:        ui.NewSignal("stopped"),
		AllowViewOnlyDowngrd: ui.NewSignal(false),
		DirectURI:         ui.NewSignal(""),
		RelayURI:          ui.NewSignal(""),
		RelayConnected:    ui.NewSignal(false),
		RelayError:        ui.NewSignal(""),
		StatsBadge:        ui.NewSignal(""),
		ErrorText:         ui.NewSignal(""),
		PendingApprovals:  ui.NewSignalFunc([]mydesk.PendingApproval{}, nil),
		ConnectedViewers:  ui.NewSignalFunc([]mydesk.ViewerSnapshot{}, nil),

		SelectedNIC:         ui.NewSignal("0.0.0.0"),
		AvailableNICs:       ui.NewSignalFunc(mydesk.DefaultBootstrapNetworkInterfaces(), nil),
		LANSubnetTarget:     ui.NewSignal(""),
		LANScanError:        ui.NewSignal(""),
		DiscoveredLANPeers:  ui.NewSignalFunc([]mydesk.LANPeer{}, nil),
		LANScanning:         ui.NewSignal(false),
		ProcessElevated:     ui.NewSignal(mydesk.IsCurrentProcessElevated()),
		UACHelperActive:     ui.NewSignal(false),
		AutoConsoleHandoff:  ui.NewSignal(true),
		WinServiceInstalled: ui.NewSignal(winSvc.Installed),
		WinServiceRunning:   ui.NewSignal(winSvc.Running),
		MacScreenGranted:    ui.NewSignal(macPerm.ScreenRecordingGranted),
		MacAccessGranted:    ui.NewSignal(macPerm.AccessibilityGranted),

		HubSectionOpen: ui.NewSignal(false),
		HubBindAddr:    ui.NewSignal(fmt.Sprintf("0.0.0.0:%d", mydesk.DefaultRelayPort)),
		HubToken:       ui.NewSignal(""),
		HubRunning:     ui.NewSignal(false),
		HubListenAddr:  ui.NewSignal(""),
		HubStatsBadge:  ui.NewSignal(""),

		RemoteTarget:   ui.NewSignal(""),
		RemotePassword: ui.NewSignal(""),
		RemoteViewOnly: ui.NewSignal(false),
		DebugLevel:     ui.NewSignal(mydesk.GlobalDebugLevel()),
		RelayMgr:       NewMyDeskRelayMgrState(),
	}
}

// ToStoredMyDeskConfig snapshots all user-configured MyDesk Host, Hub, and Quick-Connect parameters for Vault persistence.
func (u *MyDeskUIState) ToStoredMyDeskConfig() *vault.StoredMyDeskConfig {
	if u == nil {
		return nil
	}
	allowIn := u.AllowInput.Peek()
	allowFl := u.AllowFiles.Peek()
	allowSh := u.AllowShell.Peek()
	reqApp := u.RequireApproval.Peek()
	multiVw := u.AllowMultiViewers.Peek()
	prefUDP := u.PreferUDPP2P.Peek()
	autoCon := u.AutoConsoleHandoff.Peek()
	allowVOD := u.AllowViewOnlyDowngrd != nil && u.AllowViewOnlyDowngrd.Peek()
	hubOpen := u.HubSectionOpen.Peek()
	remVO := u.RemoteViewOnly.Peek()
	devID := strings.TrimSpace(u.DeviceID.Peek())
	if devID == "" {
		devID = mydesk.HardwareBoundDeviceID()
	}
	return &vault.StoredMyDeskConfig{
		DeviceID:           mydesk.FormatCanonicalDeviceID(devID),
		AccessPassword:     strings.TrimSpace(u.AccessPassword.Peek()),
		SelectedNIC:        strings.TrimSpace(u.SelectedNIC.Peek()),
		BindAddr:           strings.TrimSpace(u.BindAddr.Peek()),
		SourceDisplay:      strings.TrimSpace(u.SourceDisplay.Peek()),
		QualityMode:        strings.TrimSpace(u.QualityMode.Peek()),
		TargetFPS:          u.TargetFPS.Peek(),
		FPSMigratedV146:    true,
		AllowInput:         &allowIn,
		AllowFiles:         &allowFl,
		AllowShell:         &allowSh,
		RequireApproval:    &reqApp,
		AllowMultiViewers:  &multiVw,
		PreferUDPP2P:       &prefUDP,
		AutoConsoleHandoff:     &autoCon,
		AllowViewOnlyDowngrade: &allowVOD,
		WaylandRestoreToken:    strings.TrimSpace(u.WaylandRestoreToken),
		SharedRootDir:      strings.TrimSpace(u.SharedRootDir.Peek()),
		RelayAddr:          strings.TrimSpace(u.RelayAddr.Peek()),
		RelayToken:         strings.TrimSpace(u.RelayToken.Peek()),
		RelayServers:       cloneStoredRelayServers(u.ensureRelayMgr().Servers.Peek()),
		ActiveHostRelayID:  strings.TrimSpace(u.ensureRelayMgr().ActiveHostRelayID.Peek()),
		HubSectionOpen:     &hubOpen,
		HubBindAddr:        strings.TrimSpace(u.HubBindAddr.Peek()),
		HubToken:           strings.TrimSpace(u.HubToken.Peek()),
		RemoteTarget:       strings.TrimSpace(u.RemoteTarget.Peek()),
		RemoteViewOnly:     &remVO,
	}
}

// ApplyStoredMyDeskConfig restores persisted MyDesk settings from Vault while keeping Device ID
// deterministically anchored to the machine's hardware UUID when empty or invalid.
func (u *MyDeskUIState) ApplyStoredMyDeskConfig(cfg *vault.StoredMyDeskConfig) {
	if u == nil || cfg == nil {
		return
	}
	hwID := mydesk.HardwareBoundDeviceID()
	if strings.TrimSpace(cfg.DeviceID) != "" && mydesk.IsValidFormattedDeviceID(cfg.DeviceID) {
		u.DeviceID.Set(mydesk.FormatCanonicalDeviceID(cfg.DeviceID))
	} else {
		u.DeviceID.Set(hwID)
	}
	if strings.TrimSpace(cfg.AccessPassword) != "" {
		u.AccessPassword.Set(strings.TrimSpace(cfg.AccessPassword))
	}
	if strings.TrimSpace(cfg.SelectedNIC) != "" {
		u.SelectedNIC.Set(strings.TrimSpace(cfg.SelectedNIC))
	}
	if strings.TrimSpace(cfg.BindAddr) != "" {
		u.BindAddr.Set(strings.TrimSpace(cfg.BindAddr))
	}
	if strings.TrimSpace(cfg.SourceDisplay) != "" {
		u.SourceDisplay.Set(strings.TrimSpace(cfg.SourceDisplay))
	}
	if strings.TrimSpace(cfg.QualityMode) != "" {
		u.QualityMode.Set(strings.TrimSpace(cfg.QualityMode))
	}
	if cfg.TargetFPS > 0 {
		if !cfg.FPSMigratedV146 && (cfg.TargetFPS == 24 || cfg.TargetFPS == 30) {
			u.TargetFPS.Set(60)
		} else {
			u.TargetFPS.Set(cfg.TargetFPS)
		}
	}
	if cfg.AllowInput != nil {
		u.AllowInput.Set(*cfg.AllowInput)
	}
	if cfg.AllowFiles != nil {
		u.AllowFiles.Set(*cfg.AllowFiles)
	}
	if cfg.AllowShell != nil {
		u.AllowShell.Set(*cfg.AllowShell)
	}
	if cfg.RequireApproval != nil {
		u.RequireApproval.Set(*cfg.RequireApproval)
	}
	if cfg.AllowMultiViewers != nil {
		u.AllowMultiViewers.Set(*cfg.AllowMultiViewers)
	}
	if cfg.PreferUDPP2P != nil {
		u.PreferUDPP2P.Set(*cfg.PreferUDPP2P)
	}
	if cfg.AutoConsoleHandoff != nil {
		u.AutoConsoleHandoff.Set(*cfg.AutoConsoleHandoff)
	}
	if cfg.AllowViewOnlyDowngrade != nil && u.AllowViewOnlyDowngrd != nil {
		u.AllowViewOnlyDowngrd.Set(*cfg.AllowViewOnlyDowngrade)
	}
	if strings.TrimSpace(cfg.WaylandRestoreToken) != "" {
		u.WaylandRestoreToken = strings.TrimSpace(cfg.WaylandRestoreToken)
	}
	u.SharedRootDir.Set(strings.TrimSpace(cfg.SharedRootDir))
	u.RelayAddr.Set(strings.TrimSpace(cfg.RelayAddr))
	u.RelayToken.Set(strings.TrimSpace(cfg.RelayToken))
	{
		mgr := u.ensureRelayMgr()
		servers, activeHostID := EnsureLegacyRelayMigrated(cfg)
		mgr.Servers.Set(servers)
		mgr.ActiveHostRelayID.Set(activeHostID)
		if defSrv, ok := findDefaultRelayServer(servers); ok {
			mgr.SelectedConnectRelayID.Set(defSrv.ID)
		}
		if activeHostID != "" && activeHostID != "none" {
			if srv, ok := findRelayServerByID(servers, activeHostID); ok && strings.TrimSpace(cfg.RelayAddr) == "" {
				u.RelayAddr.Set(srv.Addr)
				u.RelayToken.Set(srv.Token)
			}
		}
	}
	if cfg.HubSectionOpen != nil {
		u.HubSectionOpen.Set(*cfg.HubSectionOpen)
	}
	if strings.TrimSpace(cfg.HubBindAddr) != "" {
		u.HubBindAddr.Set(strings.TrimSpace(cfg.HubBindAddr))
	}
	u.HubToken.Set(strings.TrimSpace(cfg.HubToken))
	u.RemoteTarget.Set(strings.TrimSpace(cfg.RemoteTarget))
	if cfg.RemoteViewOnly != nil {
		u.RemoteViewOnly.Set(*cfg.RemoteViewOnly)
	}
}

func (u *MyDeskUIState) stopPollLoop() {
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

// isValidDebouncedBindAddr reports whether raw is a complete `host:port` suitable for automatic
// debounced listener rebinding without interrupting the user mid-keystroke (ports 1..1023 still work via Enter/OnSubmit).
func isValidDebouncedBindAddr(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return false
	}
	p, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || (p != 0 && (p < 1024 || p > 65535)) {
		return false
	}
	h := strings.TrimSpace(host)
	if h == "" || strings.EqualFold(h, "localhost") {
		return true
	}
	return net.ParseIP(h) != nil
}

func (a *AppState) refreshMyDeskHostLiveURIs() {
	if a == nil || a.MyDeskHost == nil || a.MyDeskUI == nil || !a.MyDeskHost.IsRunning() {
		return
	}
	u := a.MyDeskUI
	snap := a.MyDeskHost.Snapshot()
	if snap.DeviceID != "" && u.DeviceID.Peek() != snap.DeviceID {
		u.DeviceID.Set(snap.DeviceID)
	}
	u.DirectURI.Set(a.MyDeskHost.DirectURI(""))
	u.RelayURI.Set(a.MyDeskHost.RelayURI())
	u.RelayConnected.Set(snap.RelayConnected)
	u.RelayError.Set(snap.RelayError)
	u.StatsBadge.Set(formatMyDeskHostStats(snap))
}

// ApplyMyDeskAccessPasswordLive hot-updates the E2EE Access Password on a running MyDesk Host without restarting it.
func (a *AppState) ApplyMyDeskAccessPasswordLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	pw := strings.TrimSpace(u.AccessPassword.Peek())
	if pw != "" && a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		if err := a.MyDeskHost.SetAccessPassword(pw); err == nil {
			u.ErrorText.Set("")
			a.refreshMyDeskHostLiveURIs()
		}
	}
	a.SyncMyDeskWindowsServiceConfigIfInstalled()
	_ = a.SaveVault()
}

// ApplyMyDeskDeviceIDLive hot-updates the Host Device ID (and re-registers with any active Relay Hub) without restarting capture.
func (a *AppState) ApplyMyDeskDeviceIDLive(formatSignal bool) {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	raw := strings.TrimSpace(u.DeviceID.Peek())
	norm := mydesk.NormalizeDeviceID(raw)
	if norm != "" {
		if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
			if pretty, err := a.MyDeskHost.SetDeviceID(raw); err == nil {
				if formatSignal && u.DeviceID.Peek() != pretty {
					u.DeviceID.Set(pretty)
				}
				u.ErrorText.Set("")
				a.refreshMyDeskHostLiveURIs()
			}
		} else if formatSignal {
			pretty := mydesk.FormatCanonicalDeviceID(raw)
			if pretty != "" && u.DeviceID.Peek() != pretty {
				u.DeviceID.Set(pretty)
			}
		}
	}
	a.SyncMyDeskWindowsServiceConfigIfInstalled()
	_ = a.SaveVault()
}

// ApplyMyDeskListenBindLive hot-rebinds the direct TCP/UDP listener and LAN responder without closing OS screen capture.
func (a *AppState) ApplyMyDeskListenBindLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	a.SyncMyDeskWindowsServiceConfigIfInstalled()
	_ = a.SaveVault()
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		if _, err := a.MyDeskHost.RebindListenAddr(strings.TrimSpace(u.BindAddr.Peek())); err != nil {
			u.ErrorText.Set(err.Error())
			a.ToastError("MyDesk", err.Error())
			if a.StatusBanner != nil {
				a.StatusBanner.Set("MyDesk: " + err.Error())
			}
			return
		}
		u.ErrorText.Set("")
		a.refreshMyDeskHostLiveURIs()
	}
}

// ApplyMyDeskQualityModeLive hot-updates the Host quality preset across active and future MyDesk viewers.
func (a *AppState) ApplyMyDeskQualityModeLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		a.MyDeskHost.SetQualityMode(a.MyDeskUI.QualityMode.Peek())
		a.refreshMyDeskHostLiveURIs()
	}
	a.SyncMyDeskWindowsServiceConfigIfInstalled()
	_ = a.SaveVault()
}

// ApplyMyDeskPreferUDPP2PLive hot-toggles direct UDP streaming and Relay UDP P2P hole-punching on a running Host.
func (a *AppState) ApplyMyDeskPreferUDPP2PLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		a.MyDeskHost.SetPreferUDPP2P(a.MyDeskUI.PreferUDPP2P.Peek())
		a.refreshMyDeskHostLiveURIs()
	}
	a.SyncMyDeskWindowsServiceConfigIfInstalled()
	_ = a.SaveVault()
}

// ApplyMyDeskRelayConfigLive hot-switches outbound Public NAT Relay Hub registration on a running Host without closing capture.
func (a *AppState) ApplyMyDeskRelayConfigLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		if err := a.MyDeskHost.SetRelayConfig(u.RelayAddr.Peek(), u.RelayToken.Peek()); err != nil {
			u.ErrorText.Set(err.Error())
			a.ToastError("MyDesk", err.Error())
		} else {
			u.ErrorText.Set("")
		}
		a.refreshMyDeskHostLiveURIs()
	}
	a.SyncMyDeskWindowsServiceConfigIfInstalled()
	_ = a.SaveVault()
}

// ApplyMyDeskRelayHubTokenLive hot-updates the authentication token on the built-in Self-Hosted Relay Hub.
func (a *AppState) ApplyMyDeskRelayHubTokenLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	tok := strings.TrimSpace(u.HubToken.Peek())
	if a.MyDeskRelay != nil && a.MyDeskRelay.IsRunning() {
		a.MyDeskRelay.SetRelayToken(tok)
		localHubAddr := mydesk.NormalizeRelayAddr(normalizeLoopbackTarget(u.HubListenAddr.Peek()))
		if localHubAddr != "" && mydesk.NormalizeRelayAddr(u.RelayAddr.Peek()) == localHubAddr {
			u.RelayToken.Set(tok)
			a.ApplyMyDeskRelayConfigLive()
			return
		}
	}
	_ = a.SaveVault()
}

// ApplyMyDeskRelayHubBindLive hot-rebinds the built-in Self-Hosted Relay Hub when its listen address changes.
func (a *AppState) ApplyMyDeskRelayHubBindLive() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	_ = a.SaveVault()
	if u.HubRunning.Peek() {
		target := strings.TrimSpace(u.HubBindAddr.Peek())
		if target != "" && target != strings.TrimSpace(u.HubListenAddr.Peek()) {
			_, _ = a.StartMyDeskRelayHub()
		}
	}
}

// RegenerateMyDeskPassword rotates the Host E2EE Access Password live without restarting active capture or listeners.
func (a *AppState) RegenerateMyDeskPassword() string {
	if a == nil {
		return ""
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	pw := mydesk.GenerateAccessPassword()
	a.MyDeskUI.AccessPassword.Set(pw)
	a.ApplyMyDeskAccessPasswordLive()
	return pw
}

func (a *AppState) wireMyDeskHostCallbacks() {
	if a == nil || a.MyDeskHost == nil {
		return
	}
	a.MyDeskHost.SetApprovalChangeCallback(func() {
		if a.MyDeskHost == nil || a.MyDeskUI == nil {
			return
		}
		pend := a.MyDeskHost.PendingApprovals()
		viewers := a.MyDeskHost.Viewers()
		a.PostUI(func() {
			a.MyDeskUI.PendingApprovals.Set(pend)
			a.MyDeskUI.ConnectedViewers.Set(viewers)
			a.SyncMyDeskRemoteIndicatorWindow()
		})
	})
	a.MyDeskHost.SetViewerChangeCallback(func() {
		if a.MyDeskHost == nil || a.MyDeskUI == nil {
			return
		}
		viewers := a.MyDeskHost.Viewers()
		pend := a.MyDeskHost.PendingApprovals()
		a.PostUI(func() {
			a.MyDeskUI.ConnectedViewers.Set(viewers)
			a.MyDeskUI.PendingApprovals.Set(pend)
			a.SyncMyDeskRemoteIndicatorWindow()
		})
	})
}

func (a *AppState) buildMyDeskHostConfigFromUI(u *MyDeskUIState) mydesk.HostConfig {
	a.wireMyDeskHostCallbacks()
	return mydesk.HostConfig{
		BindAddr:                  strings.TrimSpace(u.BindAddr.Peek()),
		DeviceID:                  strings.TrimSpace(u.DeviceID.Peek()),
		AccessPassword:            strings.TrimSpace(u.AccessPassword.Peek()),
		AllowInput:                u.AllowInput.Peek(),
		AllowFiles:                u.AllowFiles.Peek(),
		AllowShell:                u.AllowShell.Peek(),
		RequireApproval:           u.RequireApproval.Peek(),
		AllowMultipleViewers:      u.AllowMultiViewers.Peek(),
		AutoConsoleHandoff:        u.AutoConsoleHandoff.Peek(),
		AllowViewOnlyDowngrade:    u.AllowViewOnlyDowngrd != nil && u.AllowViewOnlyDowngrd.Peek(),
		WaylandRestoreToken:       strings.TrimSpace(u.WaylandRestoreToken),
		OnWaylandRestoreToken: func(tok string) {
			u.WaylandRestoreToken = strings.TrimSpace(tok)
			_ = a.SaveVault()
		},
		SharedRootDir:             strings.TrimSpace(u.SharedRootDir.Peek()),
		SourceDisplay:             strings.TrimSpace(u.SourceDisplay.Peek()),
		QualityMode:               strings.TrimSpace(u.QualityMode.Peek()),
		TargetFPS:                 u.TargetFPS.Peek(),
		RelayAddr:                 strings.TrimSpace(u.RelayAddr.Peek()),
		RelayToken:                strings.TrimSpace(u.RelayToken.Peek()),
		DisableUDP:                !u.PreferUDPP2P.Peek(),
		DiscoveryPort:             u.DiscoveryPort,
		CustomFileClipboardSetter: func(paths []string) error { return a.WriteFilesToHostOSClipboard(paths) },
		CustomFileClipboardGetter: func() ([]string, error) { return a.ReadFilesFromHostOSClipboard(), nil },
	}
}

func (a *AppState) applyMyDeskHostStartedUI(u *MyDeskUIState, err error) {
	if err != nil {
		u.Running.Set(false)
		u.ErrorText.Set(err.Error())
		a.ToastError("MyDesk", err.Error())
		a.StatusBanner.Set("MyDesk: " + err.Error())
		return
	}
	snap := a.MyDeskHost.Snapshot()
	u.DeviceID.Set(snap.DeviceID)
	u.Running.Set(true)
	u.ErrorText.Set("")
	u.DirectURI.Set(a.MyDeskHost.DirectURI(""))
	u.RelayURI.Set(a.MyDeskHost.RelayURI())
	u.RelayConnected.Set(snap.RelayConnected)
	u.ProcessElevated.Set(snap.ProcessElevated)
	u.UACHelperActive.Set(snap.UACHelperActive)
	u.StatsBadge.Set(formatMyDeskHostStats(snap))
	if u.AttachedOwner != nil {
		u.AttachedOwner.Set(false)
	}
	a.BindEmbeddedMyDeskOwnerIPC()
	a.StatusBanner.Set(a.TP("mydesk.started_msg") + " · ID " + snap.DeviceID)
	_ = a.SaveVault()
	a.SyncMyDeskRemoteIndicatorWindow()
	a.ensureMyDeskPollLoop()
}

// RequestStartMyDeskHostAsync starts the MyDesk Host Server without blocking the GUI main thread
// (critical on Linux Wayland where xdg-desktop-portal RemoteDesktop/ScreenCast permission and PipeWire/GStreamer
// negotiation must never freeze the GTK4/Wayland event loop).
func (a *AppState) RequestStartMyDeskHostAsync() {
	if a == nil {
		return
	}
	if resp, sock, ok := a.ProbeExternalMyDeskOwnerIPC(); ok {
		if resp.Status.Phase == "running" || resp.Status.Phase == "blocked" || resp.Status.Phase == "authorizing" {
			a.ApplyExternalMyDeskOwnerSnapshot(resp, sock)
			return
		}
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			r2, err := mydesk.CallControlIPC(ctx, sock, mydesk.ControlIPCRequest{Method: "start", WaitTimeoutMs: 15000})
			if err == nil {
				a.ApplyExternalMyDeskOwnerSnapshot(r2, sock)
			}
		}()
		return
	}
	if a.MyDeskHost == nil {
		a.MyDeskHost = mydesk.NewHostServer()
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	if u.Authorizing != nil && u.Authorizing.Peek() {
		return
	}
	if !webshare.IsWaylandSession() {
		_ = a.StartMyDeskHost()
		return
	}

	epoch := u.startEpoch.Add(1)
	u.stopPollLoop()
	u.Authorizing.Set(true)
	u.ErrorText.Set("")
	a.StatusBanner.Set(a.TP("webshare.auth_hint"))
	cfg := a.buildMyDeskHostConfigFromUI(u)
	hostSrv := a.MyDeskHost

	go func() {
		u.lifecycleMu.Lock()
		if u.startEpoch.Load() != epoch {
			u.lifecycleMu.Unlock()
			return
		}
		_, err := hostSrv.Start(cfg)
		u.lifecycleMu.Unlock()

		a.PostUI(func() {
			if u.startEpoch.Load() != epoch {
				return
			}
			u.Authorizing.Set(false)
			a.applyMyDeskHostStartedUI(u, err)
		})
	}()
}

// RequestStopMyDeskHostAsync updates the UI switch immediately (0ms lag) and tears down the MyDesk Host Server
// and Wayland PipeWire/GStreamer resources off the GTK4 UI thread, immediately canceling any in-flight portal prompt.
func (a *AppState) RequestStopMyDeskHostAsync() {
	if a == nil {
		return
	}
	if !webshare.IsWaylandSession() {
		a.StopMyDeskHost()
		return
	}
	if a.MyDeskUI != nil {
		u := a.MyDeskUI
		u.startEpoch.Add(1)
		if u.Authorizing != nil {
			u.Authorizing.Set(false)
		}
		u.Running.Set(false)
		u.ErrorText.Set("")
		u.RelayConnected.Set(false)
		u.DirectURI.Set("")
		u.RelayURI.Set("")
		u.PendingApprovals.Set([]mydesk.PendingApproval{})
		u.ConnectedViewers.Set([]mydesk.ViewerSnapshot{})
		a.CloseMyDeskRemoteIndicatorWindow()
		if !u.HubRunning.Peek() {
			u.stopPollLoop()
		}
	}
	if a.StatusBanner != nil {
		a.StatusBanner.Set(a.TP("mydesk.stopped_msg"))
	}
	if a.MyDeskUI != nil && a.MyDeskUI.AttachedOwner != nil && a.MyDeskUI.AttachedOwner.Peek() && (a.MyDeskHost == nil || !a.MyDeskHost.IsRunning()) {
		a.MyDeskUI.pollMu.Lock()
		sock := a.MyDeskUI.attachedSock
		a.MyDeskUI.pollMu.Unlock()
		a.MyDeskUI.AttachedOwner.Set(false)
		a.MyDeskUI.AttachedOwnerKind.Set("")
		a.MyDeskUI.AttachedPhase.Set("stopped")
		if sock != "" {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, _ = mydesk.CallControlIPC(ctx, sock, mydesk.ControlIPCRequest{Method: "stop"})
			}()
		}
		return
	}
	a.UnbindEmbeddedMyDeskOwnerIPC()
	hostSrv := a.MyDeskHost
	u := a.MyDeskUI
	if hostSrv != nil {
		hostSrv.CancelPendingPrepare()
		go func() {
			if u != nil {
				u.lifecycleMu.Lock()
				defer u.lifecycleMu.Unlock()
			}
			hostSrv.Stop()
		}()
	}
}

// StartMyDeskHost starts the local MyDesk E2EE Remote Control Host Server and optional Public Relay registration.
func (a *AppState) StartMyDeskHost() error {
	if a == nil {
		return fmt.Errorf("nil app state")
	}
	if resp, sock, ok := a.ProbeExternalMyDeskOwnerIPC(); ok {
		if resp.Status.Phase == "running" || resp.Status.Phase == "blocked" {
			a.ApplyExternalMyDeskOwnerSnapshot(resp, sock)
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		r2, err := mydesk.CallControlIPC(ctx, sock, mydesk.ControlIPCRequest{Method: "start", WaitTimeoutMs: 12000})
		if err != nil {
			return err
		}
		a.ApplyExternalMyDeskOwnerSnapshot(r2, sock)
		if !r2.OK && r2.Error != "" {
			return fmt.Errorf("%s", r2.Error)
		}
		return nil
	}
	if a.MyDeskHost == nil {
		a.MyDeskHost = mydesk.NewHostServer()
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	u.stopPollLoop()

	cfg := a.buildMyDeskHostConfigFromUI(u)
	_, err := a.MyDeskHost.Start(cfg)
	a.applyMyDeskHostStartedUI(u, err)
	return err
}

// StopMyDeskHost stops the local MyDesk Remote Control Host Server.
func (a *AppState) StopMyDeskHost() {
	if a == nil {
		return
	}
	if a.MyDeskUI != nil && a.MyDeskUI.AttachedOwner != nil && a.MyDeskUI.AttachedOwner.Peek() && (a.MyDeskHost == nil || !a.MyDeskHost.IsRunning()) {
		a.MyDeskUI.pollMu.Lock()
		sock := a.MyDeskUI.attachedSock
		a.MyDeskUI.pollMu.Unlock()
		if sock != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _ = mydesk.CallControlIPC(ctx, sock, mydesk.ControlIPCRequest{Method: "stop"})
			cancel()
		}
		a.MyDeskUI.AttachedOwner.Set(false)
		a.MyDeskUI.AttachedOwnerKind.Set("")
		a.MyDeskUI.AttachedPhase.Set("stopped")
	}
	a.UnbindEmbeddedMyDeskOwnerIPC()
	if a.MyDeskHost != nil {
		a.MyDeskHost.Stop()
	}
	if a.MyDeskUI != nil {
		a.MyDeskUI.Running.Set(false)
		a.MyDeskUI.RelayConnected.Set(false)
		a.MyDeskUI.DirectURI.Set("")
		a.MyDeskUI.RelayURI.Set("")
		a.MyDeskUI.PendingApprovals.Set([]mydesk.PendingApproval{})
		a.MyDeskUI.ConnectedViewers.Set([]mydesk.ViewerSnapshot{})
		a.CloseMyDeskRemoteIndicatorWindow()
		if !a.MyDeskUI.HubRunning.Peek() {
			a.MyDeskUI.stopPollLoop()
		}
	}
	if a.StatusBanner != nil {
		a.StatusBanner.Set(a.TP("mydesk.stopped_msg"))
	}
}

// StartMyDeskRelayHub starts the built-in zero-trust Public NAT Relay Hub (`RelayServer`).
func (a *AppState) StartMyDeskRelayHub() (string, error) {
	if a == nil {
		return "", fmt.Errorf("nil app state")
	}
	if a.MyDeskRelay == nil {
		a.MyDeskRelay = mydesk.NewRelayServer()
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	hubTok := strings.TrimSpace(u.HubToken.Peek())
	if hubTok == "" {
		hubTok = mydesk.GenerateRelayAuthToken()
		u.HubToken.Set(hubTok)
		if strings.TrimSpace(u.RelayToken.Peek()) == "" {
			u.RelayToken.Set(hubTok)
		}
	}
	addr, err := a.MyDeskRelay.Start(strings.TrimSpace(u.HubBindAddr.Peek()), hubTok)
	if err != nil {
		u.HubRunning.Set(false)
		u.ErrorText.Set(err.Error())
		a.ToastError("MyDesk", err.Error())
		return "", err
	}
	u.HubRunning.Set(true)
	u.HubListenAddr.Set(addr)
	u.HubStatsBadge.Set(formatMyDeskHubStats(a.MyDeskRelay.Snapshot()))
	u.ErrorText.Set("")
	_ = a.SaveVault()
	a.ensureMyDeskPollLoop()
	return addr, nil
}

// StopMyDeskRelayHub stops the built-in Public NAT Relay Hub.
func (a *AppState) StopMyDeskRelayHub() {
	if a == nil {
		return
	}
	if a.MyDeskRelay != nil {
		a.MyDeskRelay.Stop()
	}
	if a.MyDeskUI != nil {
		a.MyDeskUI.HubRunning.Set(false)
		a.MyDeskUI.HubListenAddr.Set("")
		if !a.MyDeskUI.Running.Peek() {
			a.MyDeskUI.stopPollLoop()
		}
	}
}

// StopMyDeskHostAndRelay stops both the MyDesk Host Server and any active built-in Public Relay Hub.
func (a *AppState) StopMyDeskHostAndRelay() {
	if a == nil {
		return
	}
	if a.MyDeskUI != nil {
		a.MyDeskUI.stopPollLoop()
	}
	if a.MyDeskHost != nil {
		a.MyDeskHost.Stop()
	}
	if a.MyDeskRelay != nil {
		a.MyDeskRelay.Stop()
	}
	if a.MyDeskUI != nil {
		a.MyDeskUI.Running.Set(false)
		a.MyDeskUI.HubRunning.Set(false)
		a.MyDeskUI.PendingApprovals.Set([]mydesk.PendingApproval{})
		a.MyDeskUI.ConnectedViewers.Set([]mydesk.ViewerSnapshot{})
	}
	a.CloseMyDeskRemoteIndicatorWindow()
}

// ConnectMyDeskQuick opens an interactive `ViewModeDesktop` remote control tab from a `mydesk://` URI,
// direct `host:port`, or 9-digit `Device ID` (routed through `RelayAddr`).
func (a *AppState) ConnectMyDeskQuick() (*TabSession, error) {
	if a == nil {
		return nil, fmt.Errorf("nil app state")
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	target := strings.TrimSpace(u.RemoteTarget.Peek())
	pw := strings.TrimSpace(u.RemotePassword.Peek())
	relayAddr := strings.TrimSpace(u.RelayAddr.Peek())
	relayTok := strings.TrimSpace(u.RelayToken.Peek())
	if srv, ok := a.ResolveMyDeskRelayByIDOrDefault(u.ensureRelayMgr().SelectedConnectRelayID.Peek()); ok {
		relayAddr = srv.Addr
		relayTok = srv.Token
	}
	viewOnly := u.RemoteViewOnly.Peek()

	if target == "" {
		err := mydesk.NewProtocolError(mydesk.StatusBadTarget, "quick-connect", "", "target IP, Device ID, or mydesk:// URI is required", nil)
		msg := FormatMyDeskErrorSummaryPeek(a, err.Error())
		u.ErrorText.Set(msg)
		a.ToastError("MyDesk", msg)
		return nil, err
	}

	// Support pasting combined `842-195-637 / AccessPassword` copied via the 1-Click Copy ID/Password button
	if !strings.HasPrefix(strings.ToLower(target), "mydesk://") && strings.Contains(target, "/") {
		parts := strings.SplitN(target, "/", 2)
		left := strings.TrimSpace(parts[0])
		right := strings.TrimSpace(parts[1])
		if right != "" && (mydesk.IsNineDigitDeviceID(left) || net.ParseIP(left) != nil || strings.Contains(left, ":")) {
			target = left
			u.RemoteTarget.Set(left)
			if pw == "" {
				pw = right
				u.RemotePassword.Set(right)
			}
		}
	}

	var uriStr string
	var title string

	if strings.HasPrefix(strings.ToLower(target), "mydesk://") {
		parsed, err := url.Parse(target)
		if err != nil {
			pErr := mydesk.NewProtocolError(mydesk.StatusBadTarget, "quick-connect", target, err.Error(), err)
			msg := FormatMyDeskErrorSummaryPeek(a, pErr.Error())
			u.ErrorText.Set(msg)
			a.ToastError("MyDesk", msg)
			return nil, pErr
		}
		if pw != "" {
			parsed.User = url.UserPassword("", pw)
		}
		if viewOnly {
			q := parsed.Query()
			q.Set("view_only", "true")
			parsed.RawQuery = q.Encode()
		}
		uriStr = parsed.String()
		title = "MyDesk · " + CompactEndpoint(uriStr)
	} else if isNineDigitMyDeskID(target) {
		if relayAddr == "" && u.HubRunning.Peek() && u.HubListenAddr.Peek() != "" {
			relayAddr = normalizeLoopbackTarget(u.HubListenAddr.Peek())
		}
		hostPart := "lan"
		if relayAddr != "" {
			if _, _, sErr := net.SplitHostPort(relayAddr); sErr != nil {
				relayAddr = fmt.Sprintf("%s:%d", relayAddr, mydesk.DefaultRelayPort)
			}
			hostPart = relayAddr
		}
		normID := mydesk.NormalizeDeviceID(target)
		prettyID := normID
		if len(normID) == 9 {
			prettyID = normID[0:3] + "-" + normID[3:6] + "-" + normID[6:9]
		}
		built := &url.URL{
			Scheme: "mydesk",
			Host:   hostPart,
			Path:   "/" + prettyID,
		}
		if pw != "" {
			built.User = url.UserPassword("", pw)
		}
		q := built.Query()
		if relayTok != "" {
			q.Set("relay_token", relayTok)
		}
		if viewOnly {
			q.Set("view_only", "true")
		}
		if !u.PreferUDPP2P.Peek() {
			q.Set("p2p", "off")
			q.Set("transport", "tcp")
		}
		built.RawQuery = q.Encode()
		uriStr = built.String()
		title = "MyDesk · " + prettyID
	} else {
		hostPort := target
		if _, _, sErr := net.SplitHostPort(hostPort); sErr != nil {
			hostPort = fmt.Sprintf("%s:%d", hostPort, mydesk.DefaultDirectPort)
		}
		built := &url.URL{
			Scheme: "mydesk",
			Host:   hostPort,
		}
		if pw != "" {
			built.User = url.UserPassword("", pw)
		}
		{
			q := built.Query()
			if viewOnly {
				q.Set("view_only", "true")
			}
			if !u.PreferUDPP2P.Peek() {
				q.Set("transport", "tcp")
			}
			built.RawQuery = q.Encode()
		}
		uriStr = built.String()
		title = "MyDesk · " + CompactEndpoint(uriStr)
	}

	u.ErrorText.Set("")
	_ = a.SaveVault()
	tab := a.OpenProtocolSessionAsync(title, uriStr, ProtocolAccentHexForURI(uriStr), ViewModeDesktop, nil, nil)
	return tab, nil
}

func isNineDigitMyDeskID(s string) bool {
	return mydesk.IsNineDigitDeviceID(s)
}

func normalizeLoopbackTarget(listenAddr string) string {
	h, p, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return listenAddr
	}
	if h == "" || h == "0.0.0.0" || h == "::" {
		return net.JoinHostPort("127.0.0.1", p)
	}
	return listenAddr
}

func formatMyDeskHostStats(snap mydesk.HostSnapshot) string {
	return fmt.Sprintf("Viewers: %d  |  Frames: %d  |  TX: %s", snap.ActiveViewers, snap.TotalFrames, formatCompactBytes(snap.TotalTXBytes))
}

func formatMyDeskHubStats(snap mydesk.RelaySnapshot) string {
	return fmt.Sprintf("Hosts: %d | P2P: %d | Tunnels: %d | Ports: %d | Relayed: %s",
		len(snap.OnlineDeviceIDs), snap.P2PSessions, snap.ActiveSessions, len(snap.PortMappings), formatCompactBytes(snap.TotalBytesRelayed))
}

func formatCompactBytes(b uint64) string {
	switch {
	case b >= 1024*1024*1024:
		return fmt.Sprintf("%.2f GB", float64(b)/(1024*1024*1024))
	case b >= 1024*1024:
		return fmt.Sprintf("%.1f MB", float64(b)/(1024*1024))
	case b >= 1024:
		return fmt.Sprintf("%.1f KB", float64(b)/1024)
	default:
		return fmt.Sprintf("%d B", b)
	}
}

func (a *AppState) ensureMyDeskPollLoop() {
	u := a.MyDeskUI
	if u == nil {
		return
	}
	u.pollMu.Lock()
	if u.pollStop != nil {
		u.pollMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	u.pollStop = stopCh
	u.pollMu.Unlock()

	go func() {
		ticker := time.NewTicker(400 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				hostRun := a.MyDeskHost != nil && a.MyDeskHost.IsRunning()
				hubRun := a.MyDeskRelay != nil && a.MyDeskRelay.IsRunning()
				attached := !hostRun && u.AttachedOwner != nil && u.AttachedOwner.Peek()
				if attached {
					if resp, sock, ok := a.ProbeExternalMyDeskOwnerIPC(); ok {
						a.ApplyExternalMyDeskOwnerSnapshot(resp, sock)
					} else {
						a.RefreshMyDeskExternalAttachment()
						attached = false
					}
				}
				if !hostRun && !hubRun && !attached {
					u.stopPollLoop()
					return
				}
				var hSnap mydesk.HostSnapshot
				var rURI string
				var dURI string
				var pend []mydesk.PendingApproval
				var viewers []mydesk.ViewerSnapshot
				if hostRun {
					hSnap = a.MyDeskHost.Snapshot()
					dURI = a.MyDeskHost.DirectURI("")
					rURI = a.MyDeskHost.RelayURI()
					pend = a.MyDeskHost.PendingApprovals()
					viewers = a.MyDeskHost.Viewers()
				}
				var hubSnap mydesk.RelaySnapshot
				if hubRun {
					hubSnap = a.MyDeskRelay.Snapshot()
				}
				a.PostUI(func() {
					if hostRun {
						prevRelayConn := u.RelayConnected.Peek()
						u.RelayConnected.Set(hSnap.RelayConnected)
						u.RelayError.Set(hSnap.RelayError)
						if prevRelayConn && !hSnap.RelayConnected {
							rAddr := strings.TrimSpace(u.RelayAddr.Peek())
							a.StatusBanner.Set(a.TP("mydesk.relay_lost_banner") + " (" + rAddr + ")")
							a.InvalidateMyDeskRelayProbeByAddr(rAddr, hSnap.RelayError)
						}
						u.ProcessElevated.Set(hSnap.ProcessElevated)
						u.UACHelperActive.Set(hSnap.UACHelperActive)
						u.StatsBadge.Set(formatMyDeskHostStats(hSnap))
						if dURI != "" {
							u.DirectURI.Set(dURI)
						}
						u.RelayURI.Set(rURI)
						u.PendingApprovals.Set(pend)
						u.ConnectedViewers.Set(viewers)
						a.SyncMyDeskRemoteIndicatorWindow()
					}
					if hubRun {
						u.HubStatsBadge.Set(formatMyDeskHubStats(hubSnap))
					}
				})
			}
		}
	}()
}

// ResolveMyDeskApproval resolves a pending incoming viewer connection request (`ApprovalFullControl`, `ApprovalViewOnly`, `ApprovalReject`).
func (a *AppState) ResolveMyDeskApproval(reqID uint64, decision mydesk.ApprovalDecision) {
	if a == nil || a.MyDeskHost == nil {
		return
	}
	a.MyDeskHost.ResolveApproval(reqID, decision)
	if a.MyDeskUI != nil {
		a.MyDeskUI.PendingApprovals.Set(a.MyDeskHost.PendingApprovals())
		a.MyDeskUI.ConnectedViewers.Set(a.MyDeskHost.Viewers())
	}
	a.SyncMyDeskRemoteIndicatorWindow()
}

// KickMyDeskViewer immediately disconnects an active remote viewer session by ID.
func (a *AppState) KickMyDeskViewer(viewerID uint64) {
	if a == nil {
		return
	}
	if a.MyDeskUI != nil && a.MyDeskUI.AttachedOwner != nil && a.MyDeskUI.AttachedOwner.Peek() && (a.MyDeskHost == nil || !a.MyDeskHost.IsRunning()) {
		a.MyDeskUI.pollMu.Lock()
		sock := a.MyDeskUI.attachedSock
		a.MyDeskUI.pollMu.Unlock()
		if sock != "" {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			resp, err := mydesk.CallControlIPC(ctx, sock, mydesk.ControlIPCRequest{Method: "kick_viewer", ViewerID: viewerID})
			cancel()
			if err == nil {
				a.ApplyExternalMyDeskOwnerSnapshot(resp, sock)
			}
		}
		return
	}
	if a.MyDeskHost == nil {
		return
	}
	if a.MyDeskHost.KickViewer(viewerID) && a.MyDeskUI != nil {
		a.MyDeskUI.ConnectedViewers.Set(a.MyDeskHost.Viewers())
	}
	a.SyncMyDeskRemoteIndicatorWindow()
}

// BroadcastHostClipboardToMyDesk pushes the local Host OS file or text clipboard over E2EE to all connected MyDesk viewers.
func (a *AppState) BroadcastHostClipboardToMyDesk() {
	if a == nil || a.MyDeskHost == nil || !a.MyDeskHost.IsRunning() {
		return
	}
	if files := a.ReadFilesFromHostOSClipboard(); len(files) > 0 {
		if cnt, err := a.MyDeskHost.OfferHostFilesToViewers(files); err == nil && cnt > 0 {
			a.StatusBanner.Set(fmt.Sprintf("%s (%d files)", a.TP("mydesk.push_clip_host"), cnt))
			return
		}
	}
	txt := a.ReadTextFromHostOSClipboard()
	if strings.TrimSpace(txt) == "" {
		return
	}
	a.MyDeskHost.BroadcastClipboard(txt)
	a.StatusBanner.Set(a.TP("mydesk.push_clip_host") + " OK")
}

// SelectMyDeskListenNIC updates the Host bind IP to the chosen local network interface while preserving the active port.
func (a *AppState) SelectMyDeskListenNIC(nicIP string) {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	nicIP = strings.TrimSpace(nicIP)
	if nicIP == "" {
		nicIP = "0.0.0.0"
	}
	u.SelectedNIC.Set(nicIP)
	u.BindAddr.Set(mydesk.ReplaceBindHostPreservingPort(u.BindAddr.Peek(), nicIP, mydesk.DefaultDirectPort))
	a.ApplyMyDeskListenBindLive()
}

// EnsureMyDeskNICListProbed enumerates local IPv4 network interfaces on first MyDesk card expansion.
func (a *AppState) EnsureMyDeskNICListProbed() {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	a.MyDeskUI.nicsProbed.Do(func() {
		a.RefreshMyDeskNICList()
	})
}

// RefreshMyDeskNICList re-enumerates active local IPv4 network interfaces for the MyDesk listen NIC selector.
func (a *AppState) RefreshMyDeskNICList() []mydesk.NetworkInterfaceOption {
	list := mydesk.ListBindableNetworkInterfaces()
	if a != nil && a.MyDeskUI != nil {
		a.MyDeskUI.AvailableNICs.Set(list)
	}
	return list
}

// StopMyDeskLANScan cancels an in-flight LAN discovery scan and resets LANScanning state immediately.
func (a *AppState) StopMyDeskLANScan() {
	if a == nil || a.MyDeskUI == nil {
		return
	}
	u := a.MyDeskUI
	u.lanScanSeq.Add(1)
	u.lanScanMu.Lock()
	cancel := u.lanScanCancel
	u.lanScanCancel = nil
	u.lanScanMu.Unlock()
	if cancel != nil {
		cancel()
	}
	u.LANScanning.Set(false)
}

// ScanMyDeskLAN probes either local LAN broadcast subnets (when `LANSubnetTarget` is empty) or a user-specified
// CIDR subnet / IPv4 range / target IP via UDP `MYDESK-LAN-1` + TCP `MRDP` banner fallback, populating `DiscoveredLANPeers`.
func (a *AppState) ScanMyDeskLAN() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	if u.LANScanning.Peek() {
		return
	}
	subnetSpec := strings.TrimSpace(u.LANSubnetTarget.Peek())
	u.LANScanError.Set("")
	u.LANScanning.Set(true)
	dPort := u.DiscoveryPort
	directPort := extractMyDeskPortNumber(u.BindAddr.Peek(), mydesk.DefaultDirectPort)
	localNIC := strings.TrimSpace(u.SelectedNIC.Peek())
	if localNIC == "127.0.0.1" {
		localNIC = "0.0.0.0"
	}

	ctxDur := 950 * time.Millisecond
	probeTimeout := 450 * time.Millisecond
	if subnetSpec != "" {
		ctxDur = 2200 * time.Millisecond
		probeTimeout = 550 * time.Millisecond
	}
	ctx, cancel := context.WithTimeout(context.Background(), ctxDur)
	runID := u.lanScanSeq.Add(1)
	u.lanScanMu.Lock()
	if u.lanScanCancel != nil {
		u.lanScanCancel()
	}
	u.lanScanCancel = cancel
	u.lanScanMu.Unlock()

	go func() {
		defer cancel()
		peers, err := mydesk.DiscoverLANHosts(ctx, mydesk.LANDiscoveryOptions{
			DiscoveryPort:    dPort,
			DirectPort:       directPort,
			Timeout:          probeTimeout,
			LocalBindIP:      localNIC,
			TargetSubnetOrIP: subnetSpec,
		})
		a.PostUI(func() {
			if u.lanScanSeq.Load() != runID {
				return
			}
			u.lanScanMu.Lock()
			u.lanScanCancel = nil
			u.lanScanMu.Unlock()
			u.LANScanning.Set(false)
			if err != nil {
				if ctx.Err() == context.Canceled {
					return
				}
				u.LANScanError.Set(err.Error())
				return
			}
			u.LANScanError.Set("")
			u.DiscoveredLANPeers.Set(peers)
		})
	}()
}

func extractMyDeskPortString(bindAddr string, fallbackPort int) string {
	trimmed := strings.TrimSpace(bindAddr)
	if _, portStr, err := net.SplitHostPort(trimmed); err == nil && strings.TrimSpace(portStr) != "" {
		return strings.TrimSpace(portStr)
	}
	if p, err := strconv.Atoi(trimmed); err == nil && p >= 0 && p <= 65535 {
		return strconv.Itoa(p)
	}
	return strconv.Itoa(fallbackPort)
}

func extractMyDeskPortNumber(bindAddr string, fallbackPort int) int {
	pStr := extractMyDeskPortString(bindAddr, fallbackPort)
	if p, err := strconv.Atoi(pStr); err == nil && p > 0 && p <= 65535 {
		return p
	}
	return fallbackPort
}

func replaceMyDeskBindPort(curBindAddr, selectedNIC, newPortStr string) string {
	host := strings.TrimSpace(selectedNIC)
	if h, _, err := net.SplitHostPort(strings.TrimSpace(curBindAddr)); err == nil && strings.TrimSpace(h) != "" {
		host = strings.TrimSpace(h)
	}
	if host == "" {
		host = "0.0.0.0"
	}
	portDigits := strings.TrimSpace(newPortStr)
	if portDigits == "" {
		portDigits = strconv.Itoa(mydesk.DefaultDirectPort)
	}
	return net.JoinHostPort(host, portDigits)
}

// MyDeskMacPermissionController abstracts macOS TCC Screen Recording & Accessibility queries and self-heal actions
// so UI workflows can be deterministically verified across all host platforms.
type MyDeskMacPermissionController interface {
	QueryStatus() mydesk.MacPermissionStatus
	OpenPrivacyPane(pane string) error
	ResetTCC(resetScreen, resetAccess bool) error
	RelaunchApp() error
}

func (a *AppState) queryMyDeskMacPermStatus() mydesk.MacPermissionStatus {
	if a != nil && a.MacPermOps != nil {
		return a.MacPermOps.QueryStatus()
	}
	return mydesk.QueryMacPermissionStatus()
}

// RefreshMyDeskMacPermissionStatus probes live macOS TCC Screen Recording and Accessibility states and updates UI signals.
func (a *AppState) RefreshMyDeskMacPermissionStatus() mydesk.MacPermissionStatus {
	st := a.queryMyDeskMacPermStatus()
	if a != nil && a.MyDeskUI != nil {
		a.RunOnUI(func() {
			if a.MyDeskUI.MacScreenGranted != nil && a.MyDeskUI.MacScreenGranted.Peek() != st.ScreenRecordingGranted {
				a.MyDeskUI.MacScreenGranted.Set(st.ScreenRecordingGranted)
			}
			if a.MyDeskUI.MacAccessGranted != nil && a.MyDeskUI.MacAccessGranted.Peek() != st.AccessibilityGranted {
				a.MyDeskUI.MacAccessGranted.Set(st.AccessibilityGranted)
			}
		})
	}
	return st
}

// MyDeskWinServiceController abstracts Windows LocalSystem service operations so UI & close-guard workflows
// can be deterministically verified on all host platforms.
type MyDeskWinServiceController interface {
	QueryStatus() mydesk.WindowsServiceStatus
	InstallAndStart(cfg mydesk.ServiceHostFileConfig) error
	Stop() error
	StopAndUninstall() error
}

func (a *AppState) queryMyDeskWinServiceStatus() mydesk.WindowsServiceStatus {
	if a != nil && a.WinServiceOps != nil {
		return a.WinServiceOps.QueryStatus()
	}
	return mydesk.QueryMyDeskWindowsServiceStatus()
}

func (a *AppState) installAndStartMyDeskWinService(cfg mydesk.ServiceHostFileConfig) error {
	if a != nil && a.WinServiceOps != nil {
		return a.WinServiceOps.InstallAndStart(cfg)
	}
	return mydesk.InstallAndStartMyDeskWindowsService(cfg)
}

func (a *AppState) stopMyDeskWinService() error {
	if a != nil && a.WinServiceOps != nil {
		return a.WinServiceOps.Stop()
	}
	return mydesk.StopMyDeskWindowsService()
}

func (a *AppState) stopAndUninstallMyDeskWinService() error {
	if a != nil && a.WinServiceOps != nil {
		return a.WinServiceOps.StopAndUninstall()
	}
	return mydesk.StopAndUninstallMyDeskWindowsService()
}

// RefreshMyDeskWindowsServiceStatus probes the live Windows `myterm-mydesk-svc` SCM status and updates UI signals,
// ensuring reopening myterm after closing while the service is running immediately displays the switch as ON.
func (a *AppState) RefreshMyDeskWindowsServiceStatus() mydesk.WindowsServiceStatus {
	st := a.queryMyDeskWinServiceStatus()
	if a != nil && a.MyDeskUI != nil {
		a.RunOnUI(func() {
			a.MyDeskUI.WinServiceInstalled.Set(st.Installed)
			a.MyDeskUI.WinServiceRunning.Set(st.Running)
		})
		a.RefreshMyDeskExternalAttachment()
	}
	return st
}

// IsMyDeskAnyHostRunning reports whether MyDesk Remote Control is active either in-process OR via Windows LocalSystem Service.
func (a *AppState) IsMyDeskAnyHostRunning() bool {
	if a == nil {
		return false
	}
	if a.MyDeskHost != nil && a.MyDeskHost.IsRunning() {
		return true
	}
	if a.MyDeskUI != nil && (a.MyDeskUI.Running.Peek() || a.MyDeskUI.WinServiceRunning.Peek()) {
		return true
	}
	return false
}

// RequestStartMyDeskHostOrServiceAsync turns ON MyDesk Remote Control via the unified top toggle switch:
// if `myterm-mydesk-svc` is already installed on Windows, it starts/refreshes the LocalSystem service;
// otherwise it starts the in-process MyDesk Host Server.
func (a *AppState) RequestStartMyDeskHostOrServiceAsync() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	if a.MyDeskUI.WinServiceInstalled.Peek() {
		a.InstallMyDeskWindowsServiceAsync()
		return
	}
	a.RequestStartMyDeskHostAsync()
}

// RequestStopMyDeskHostOrServiceAsync turns OFF MyDesk Remote Control via the unified top toggle switch,
// stopping BOTH any running Windows LocalSystem Service (`myterm-mydesk-svc`) and any in-process HostServer.
func (a *AppState) RequestStopMyDeskHostOrServiceAsync() {
	if a == nil {
		return
	}
	if a.MyDeskUI != nil && a.MyDeskUI.WinServiceRunning.Peek() {
		u := a.MyDeskUI
		if u.Running.Peek() || (a.MyDeskHost != nil && a.MyDeskHost.IsRunning()) {
			a.RequestStopMyDeskHostAsync()
		}
		go func() {
			err := a.stopMyDeskWinService()
			st := a.queryMyDeskWinServiceStatus()
			a.PostUI(func() {
				u.WinServiceInstalled.Set(st.Installed)
				u.WinServiceRunning.Set(st.Running)
				if err != nil {
					u.ErrorText.Set(err.Error())
					a.ToastError("MyDesk", err.Error())
				} else {
					u.ErrorText.Set("")
					a.StatusBanner.Set(a.TP("mydesk.stopped_msg"))
				}
			})
		}()
		return
	}
	a.RequestStopMyDeskHostAsync()
}

// RenderMyDeskRemoteControlCard renders the collapsible MyDesk E2EE Remote Control Host Service item inside `Toolkit` (`Toolkit`).
// Client connections are unified inside `New Connection -> Graphical Desktop -> MyDesk`.
func RenderMyDeskRemoteControlCard(app *AppState) {
	if app.MyDeskUI == nil {
		app.MyDeskUI = NewMyDeskUIState()
	}
	u := app.MyDeskUI

	RenderToolkitCollapsibleSection(
		app,
		"mydesk",
		IconShield,
		func() string { return app.T("mydesk.title") },
		func() bool { return u.Running.Get() || u.WinServiceRunning.Get() },
		func() {
			running := u.Running.Get() || u.WinServiceRunning.Get()
			authorizing := u.Authorizing != nil && u.Authorizing.Get()
			lbl := app.T("mydesk.start")
			if running {
				lbl = app.T("mydesk.stop")
			}
			RenderToolkitServiceSwitch(lbl, running, authorizing, func(next bool) {
				if next {
					app.RequestStartMyDeskHostOrServiceAsync()
				} else {
					app.RequestStopMyDeskHostOrServiceAsync()
				}
			})
		},
		func() {
			// Show Wayland portal authorization progress or startup error even when card is collapsed
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				authBusy := u.Authorizing != nil && u.Authorizing.Get()
				errTxt := strings.TrimSpace(u.ErrorText.Get())
				if authBusy {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(0, 9, 6, 9),
						s.Gap(6),
						s.Align(s.Center),
						s.Justify(s.SpaceBetween),
					).Children(func() {
						ui.Text(app.T("webshare.auth_hint")).
							Style(s.FontSize(10.5), s.TextColor(s.Palette.Accent), s.Grow(1), s.MinWidth(0))
						GhostPillButton(app.T("conn.cancel"), app.TP("conn.cancel"), false, func() {
							app.RequestStopMyDeskHostAsync()
						})
					})
				} else if errTxt != "" && !u.Running.Get() && !u.WinServiceRunning.Get() {
					ui.Row().Style(
						s.Width(s.Fill),
						s.Padding(0, 9, 6, 9),
						s.Gap(6),
						s.Align(s.Center),
					).Children(func() {
						ui.Text(errTxt).
							Style(s.FontSize(10.5), s.TextColor(s.Palette.Danger), s.Grow(1), s.MinWidth(0))
					})
				}
			})
		},
		func() {
			app.EnsureMyDeskNICListProbed()
			if runtime.GOOS == "darwin" || app.MacPermOps != nil {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					scOK := u.MacScreenGranted.Get()
					axOK := u.MacAccessGranted.Get()
					if scOK && axOK {
						ui.Text("● "+app.T("mydesk.mac_perm_ready_badge")).
							Style(s.FontSize(10), s.TextColor(s.Palette.Success))
						return
					}
					warnMsg := app.T("mydesk.mac_perm_both_missing")
					if !scOK && axOK {
						warnMsg = app.T("mydesk.mac_perm_screen_missing")
					} else if scOK && !axOK {
						warnMsg = app.T("mydesk.mac_perm_access_missing")
					}
					ui.Column().Style(
						s.Width(s.Fill),
						s.Padding(6, 8),
						s.Gap(4),
						s.Background(s.Palette.Background),
						s.BorderWidth(1),
						s.BorderColor(s.Palette.Warning),
					).Children(func() {
						ui.Text(warnMsg).Style(
							s.FontSize(10.5),
							s.FontWeight(s.Semibold),
							s.TextColor(s.Palette.Warning),
							s.Width(s.Fill),
						)
						ui.Text(app.T("mydesk.mac_perm_stale_hint")).Style(
							s.FontSize(9.5),
							s.TextColor(s.Palette.TextMuted),
							s.Width(s.Fill),
						)
						ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
							if !scOK {
								BorderedPillButton(app.T("mydesk.mac_btn_open_screen"), app.TP("mydesk.mac_btn_open_screen"), true, func() {
									go func() {
										if app.MacPermOps != nil {
											_ = app.MacPermOps.OpenPrivacyPane("screen")
										} else {
											_ = mydesk.RequestMacScreenRecordingPermission()
										}
										app.RefreshMyDeskMacPermissionStatus()
									}()
								})
							}
							if !axOK {
								BorderedPillButton(app.T("mydesk.mac_btn_open_access"), app.TP("mydesk.mac_btn_open_access"), true, func() {
									go func() {
										if app.MacPermOps != nil {
											_ = app.MacPermOps.OpenPrivacyPane("accessibility")
										} else {
											_ = mydesk.RequestMacAccessibilityPermission()
										}
										app.RefreshMyDeskMacPermissionStatus()
									}()
								})
							}
							BorderedPillButton(app.T("mydesk.mac_btn_reset_tcc"), app.TP("mydesk.mac_perm_stale_hint"), false, func() {
								go func() {
									var err error
									if app.MacPermOps != nil {
										err = app.MacPermOps.ResetTCC(!scOK, !axOK)
									} else {
										err = mydesk.ResetMacTCCPermissions(!scOK, !axOK)
									}
									app.RefreshMyDeskMacPermissionStatus()
									app.PostUI(func() {
										if err != nil {
											u.ErrorText.Set(err.Error())
											app.ToastError("MyDesk", err.Error())
										} else {
											app.StatusBanner.Set(app.TP("mydesk.mac_tcc_reset_ok"))
										}
									})
								}()
							})
							BorderedPillButton(app.T("mydesk.mac_btn_relaunch"), app.TP("mydesk.mac_btn_relaunch"), false, func() {
								go func() {
									var err error
									if app.MacPermOps != nil {
										err = app.MacPermOps.RelaunchApp()
									} else {
										err = mydesk.RelaunchMacAppBundle()
									}
									if err != nil {
										app.PostUI(func() { u.ErrorText.Set(err.Error()); app.ToastError("MyDesk", err.Error()) })
									}
								}()
							})
						})
					})
				})
			}

			// 1. Host Device ID & E2EE Access Password Row (Hardware-Bound Fixed ID + Vault Persistence)
			// Split into separate label & input rows so InfoHelpPopover height never offsets the right TextInput.
			ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(func() string { return app.T("mydesk.lbl_device_id") }).
							Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						InfoHelpPopover(app, func() string { return app.T("mydesk.desc") })
					})
					ui.Row().Style(s.Align(s.Center), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
						ui.Text(func() string { return app.T("mydesk.lbl_password") }).
							Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					})
				})
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					ui.TextInput(u.DeviceID).
						OnChange(func() {
							if len(mydesk.NormalizeDeviceID(u.DeviceID.Peek())) >= 9 {
								app.ApplyMyDeskDeviceIDLive(false)
							} else {
								_ = app.SaveVault()
							}
						}).
						OnSubmit(func() {
							app.ApplyMyDeskDeviceIDLive(true)
						}).
						Tooltip(app.TP("mydesk.device_id_bound_tip")).
						Style(s.Font("monospace"), s.FontSize(11.5), s.FontWeight(s.Semibold), s.Height(28), s.Grow(1), s.Basis(0), s.MinWidth(0))
					PasswordInputWithEye(app, u.AccessPassword, PasswordInputOptions{
						Font:       "monospace",
						FontSize:   11.5,
						Height:     28,
						OnChange:   func() { app.ApplyMyDeskAccessPasswordLive() },
						OnSubmit:   func() { app.ApplyMyDeskAccessPasswordLive() },
						OuterStyle: []s.Attr{s.Grow(1), s.Basis(0), s.MinWidth(0)},
					})
				})
			})

			// Quick Copy ID + Regenerate Password + Restore Hardware ID Row
			ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				GhostPillButton(app.T("mydesk.copy_id"), app.TP("mydesk.copy_id"), false, func() {
					info := u.DeviceID.Peek() + " / " + u.AccessPassword.Peek()
					app.CopyTextToClipboard(info)
					app.StatusBanner.Set(app.TP("webshare.copied") + ": ID " + u.DeviceID.Peek())
				})
				GhostPillButton(app.T("mydesk.regen_pw"), app.TP("mydesk.regen_pw"), false, func() {
					app.RegenerateMyDeskPassword()
				})
				ui.Show(func() bool {
					return mydesk.NormalizeDeviceID(u.DeviceID.Get()) != mydesk.NormalizeDeviceID(mydesk.HardwareBoundDeviceID())
				}, func() {
					GhostPillButton(app.T("mydesk.reset_hw_id_btn"), app.TP("mydesk.device_id_bound_tip"), false, func() {
						u.DeviceID.Set(mydesk.HardwareBoundDeviceID())
						app.ApplyMyDeskDeviceIDLive(true)
					})
				})
			})

			// 2. Listen Network Interface Selector + Compact Listen Port (Zero redundant IP bind box!)
			ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.lbl_listen_nic") }).
						Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Row().Style(s.Gap(6), s.Align(s.Center)).Children(func() {
						ui.Text(func() string { return app.T("mydesk.lbl_listen_port") }).
							Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
						GhostIconButton(IconRefresh, app.TP("mydesk.lbl_listen_nic"), false, func() {
							app.RefreshMyDeskNICList()
						})
					})
				})
				ui.Row().Style(s.Gap(5), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						nics := u.AvailableNICs.Get()
						vals := make([]string, 0, len(nics))
						labels := make(map[string]string, len(nics))
						for _, nic := range nics {
							lbl := nic.DisplayLabel()
							if nic.IsWildcard {
								lbl = app.T("mydesk.nic_all")
							} else if nic.IsLoopback && nic.IP == "127.0.0.1" {
								lbl = app.T("mydesk.nic_loopback")
							}
							vals = append(vals, nic.IP)
							labels[nic.IP] = lbl
						}
						ui.SelectNamed(u.SelectedNIC, vals, func(v string) string {
							if l, ok := labels[v]; ok {
								return l
							}
							return v
						}).OnChange(func() {
							app.SelectMyDeskListenNIC(u.SelectedNIC.Peek())
						}).Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
					})

					ui.Dynamic(func() {
						c := ui.Current()
						var cancelPortDebounce func()
						ui.OnCleanup(func() {
							if cancelPortDebounce != nil {
								cancelPortDebounce()
							}
						})
						portSig := ui.NewSignal(extractMyDeskPortString(u.BindAddr.Get(), mydesk.DefaultDirectPort))
						ui.TextInput(portSig).
							Placeholder("21119").
							OnChange(func() {
								if cancelPortDebounce != nil {
									cancelPortDebounce()
									cancelPortDebounce = nil
								}
								rawP := strings.TrimSpace(portSig.Peek())
								if p, err := strconv.Atoi(rawP); err == nil && p >= 0 && p <= 65535 {
									nextBind := replaceMyDeskBindPort(u.BindAddr.Peek(), u.SelectedNIC.Peek(), rawP)
									if nextBind != u.BindAddr.Peek() {
										u.BindAddr.Set(nextBind)
										app.SyncMyDeskWindowsServiceConfigIfInstalled()
										_ = app.SaveVault()
										if u.Running.Peek() && isValidDebouncedBindAddr(nextBind) {
											cancelPortDebounce = c.After(550*time.Millisecond, func() {
												cancelPortDebounce = nil
												if u.Running.Peek() {
													app.ApplyMyDeskListenBindLive()
												}
											})
										}
									}
								}
							}).
							OnSubmit(func() {
								if cancelPortDebounce != nil {
									cancelPortDebounce()
									cancelPortDebounce = nil
								}
								rawP := strings.TrimSpace(portSig.Peek())
								if p, err := strconv.Atoi(rawP); err == nil && p >= 0 && p <= 65535 {
									nextBind := replaceMyDeskBindPort(u.BindAddr.Peek(), u.SelectedNIC.Peek(), rawP)
									u.BindAddr.Set(nextBind)
									app.ApplyMyDeskListenBindLive()
								}
							}).
							Style(s.Font("monospace"), s.FontSize(11), s.Width(68), s.Shrink(0))
					})
				})
			})

			// 3. Dedicated Spacious 2-Column Codec Quality + Target FPS Row (Zero "60 F..." occlusion!)
			ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.Column().Style(s.Gap(2), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.lbl_quality") }).
						Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						qOpts := []string{"auto", "lossless", "balanced", "low_bandwidth"}
						ui.SelectNamed(u.QualityMode, qOpts, func(v string) string {
							switch v {
							case "lossless":
								return app.T("desk.qual_lossless")
							case "balanced":
								return app.T("desk.qual_balanced")
							case "low_bandwidth":
								return app.T("desk.qual_low")
							default:
								return app.T("desk.qual_auto")
							}
						}).OnChange(func() {
							app.ApplyMyDeskQualityModeLive()
						}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
				})

				ui.Column().Style(s.Gap(2), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.lbl_fps") }).
						Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Dynamic(func() {
						curFPS := max(15, u.TargetFPS.Get())
						fpsOpts := []string{"60", "45", "30", "15"}
						curStr := strconv.Itoa(curFPS)
						hasOpt := false
						for _, o := range fpsOpts {
							if o == curStr {
								hasOpt = true
								break
							}
						}
						if !hasOpt {
							fpsOpts = append([]string{curStr}, fpsOpts...)
						}
						fpsStrSig := ui.NewSignal(curStr)
						ui.SelectNamed(fpsStrSig, fpsOpts, func(v string) string {
							return v + " FPS"
						}).Label("MyDesk Host FPS").OnChange(func() {
							if parsed, err := strconv.Atoi(fpsStrSig.Peek()); err == nil && parsed >= 4 {
								u.TargetFPS.Set(parsed)
								if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
									app.MyDeskHost.SetTargetFPS(parsed)
									app.refreshMyDeskHostLiveURIs()
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							}
						}).Style(s.Width(s.Fill), s.MinWidth(0))
					})
				})
			})

			// 4. Zero-Trust Host Security Permissions & Isolated VFS Root Folder
			ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.Text(func() string { return app.T("mydesk.zerotrust_hint") }).
					Style(s.FontSize(9.5), s.TextColor(s.Palette.Accent), s.Width(s.Fill))
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					ui.Column().Style(s.Gap(3), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.Checkbox(u.RequireApproval, app.T("mydesk.require_approval")).
							OnChange(func() {
								if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
									app.MyDeskHost.SetRequireApproval(u.RequireApproval.Peek())
									app.refreshMyDeskHostLiveURIs()
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							})
						ui.Checkbox(u.AllowMultiViewers, app.T("mydesk.allow_multi_viewers")).
							OnChange(func() {
								if app.MyDeskHost != nil {
									app.MyDeskHost.SetAllowMultipleViewers(u.AllowMultiViewers.Peek())
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							})
						ui.Checkbox(u.AllowInput, app.T("mydesk.allow_input")).
							OnChange(func() {
								if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
									app.MyDeskHost.SetAllowInput(u.AllowInput.Peek())
									app.refreshMyDeskHostLiveURIs()
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							})
						ui.Checkbox(u.AllowFiles, app.T("mydesk.allow_files")).
							OnChange(func() {
								if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
									app.MyDeskHost.SetAllowFiles(u.AllowFiles.Peek())
									app.refreshMyDeskHostLiveURIs()
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							})
						ui.Checkbox(u.AllowShell, app.T("mydesk.allow_shell")).
							OnChange(func() {
								if app.MyDeskHost != nil && app.MyDeskHost.IsRunning() {
									app.MyDeskHost.SetAllowShell(u.AllowShell.Peek())
									app.refreshMyDeskHostLiveURIs()
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							})
						ui.Checkbox(u.PreferUDPP2P, app.T("mydesk.prefer_udp_p2p")).
							OnChange(func() { app.ApplyMyDeskPreferUDPP2PLive() })
						if runtime.GOOS == "windows" || app.WinServiceOps != nil {
							ui.Checkbox(u.AutoConsoleHandoff, app.T("mydesk.auto_console_handoff")).
								OnChange(func() {
									if app.MyDeskHost != nil {
										app.MyDeskHost.SetAutoConsoleHandoff(u.AutoConsoleHandoff.Peek())
									}
									app.SyncMyDeskWindowsServiceConfigIfInstalled()
									_ = app.SaveVault()
								})
						}
					})
				})
				if runtime.GOOS == "windows" || app.WinServiceOps != nil {
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						svcRunning := u.WinServiceRunning.Get()
						svcInstalled := u.WinServiceInstalled.Get()
						ready := u.ProcessElevated.Get() || u.UACHelperActive.Get()
						ui.Column().Style(s.Gap(4), s.Width(s.Fill)).Children(func() {
							if svcRunning {
								ui.Text("● "+app.T("mydesk.svc_running_badge")).
									Style(s.FontSize(10), s.TextColor(s.Palette.Success))
							} else if ready {
								ui.Text("● "+app.T("mydesk.uac_host_active")).
									Style(s.FontSize(10), s.TextColor(s.Palette.Success))
							}
							ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								GhostPillButton(app.T("mydesk.btn_handoff_console"), app.TP("mydesk.handoff_console_tip"), false, func() {
									app.HandoffMyDeskToConsoleAsync()
								})
								if svcInstalled {
									GhostPillButton(app.T("mydesk.svc_uninstall_btn"), app.TP("mydesk.svc_uninstall_btn"), false, func() {
										app.UninstallMyDeskWindowsServiceAsync()
									})
								} else {
									GhostPillButton(app.T("mydesk.svc_install_btn"), app.TP("mydesk.svc_install_btn"), true, func() {
										app.InstallMyDeskWindowsServiceAsync()
									})
								}
								if !ready && !svcRunning {
									GhostPillButton(app.T("mydesk.uac_host_btn"), app.TP("mydesk.uac_host_btn"), false, func() {
										go func() {
											if app.MyDeskHost == nil {
												app.MyDeskHost = mydesk.NewHostServer()
											}
											err := app.MyDeskHost.StartElevatedUACHelper()
											app.PostUI(func() {
												if err != nil {
													u.ErrorText.Set(err.Error())
													app.ToastError("MyDesk", err.Error())
												} else {
													u.UACHelperActive.Set(true)
													app.StatusBanner.Set(app.TP("mydesk.uac_host_active"))
												}
											})
										}()
									})
								}
							})
						})
					})
				}

				ui.Show(func() bool { return u.AllowFiles.Get() || u.AllowShell.Get() }, func() {
					ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
						ui.TextInput(u.SharedRootDir).
							Placeholder(app.TF("mydesk.shared_dir_full_ph")).
							OnChange(func() {
								if app.MyDeskHost != nil {
									app.MyDeskHost.SetSharedRootDir(u.SharedRootDir.Peek())
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							}).
							OnSubmit(func() {
								if app.MyDeskHost != nil {
									app.MyDeskHost.SetSharedRootDir(u.SharedRootDir.Peek())
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							}).
							Style(s.Font("monospace"), s.FontSize(10.5), s.Grow(1), s.MinWidth(0))
						ui.Dynamic(func() {
							_ = app.Locale.Get()
							isSandboxed := strings.TrimSpace(u.SharedRootDir.Get()) != ""
							if isSandboxed {
								GhostPillButton(app.T("mydesk.btn_full_disk"), app.TP("mydesk.shared_dir_full_ph"), false, func() {
									u.SharedRootDir.Set("")
									if app.MyDeskHost != nil {
										app.MyDeskHost.SetSharedRootDir("")
									}
									app.SyncMyDeskWindowsServiceConfigIfInstalled()
									_ = app.SaveVault()
								})
							} else {
								GhostPillButton(app.T("mydesk.btn_sandbox_dir"), app.TP("mydesk.shared_dir_full_ph"), false, func() {
									sb := mydesk.DefaultSandboxedShareDir()
									u.SharedRootDir.Set(sb)
									if app.MyDeskHost != nil {
										app.MyDeskHost.SetSharedRootDir(sb)
									}
									app.SyncMyDeskWindowsServiceConfigIfInstalled()
									_ = app.SaveVault()
								})
							}
						})
						GhostIconButton(IconFolder, app.TP("mydesk.shared_dir_full_ph"), false, func() {
							app.OpenVisualFilePicker(PickerOpenDir, app.TP("mydesk.shared_dir_full_ph"), u.SharedRootDir.Peek(), nil, func(chosen string) {
								u.SharedRootDir.Set(chosen)
								if app.MyDeskHost != nil {
									app.MyDeskHost.SetSharedRootDir(chosen)
								}
								app.SyncMyDeskWindowsServiceConfigIfInstalled()
								_ = app.SaveVault()
							})
						})
					})
				})
			})

			// 5. Public NAT Relay Registration (Saved Relay Selector + 1-Click Multi-Relay Manager)
			ui.Column().Style(s.Gap(4), s.Width(s.Fill), s.MinWidth(0)).Children(func() {
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(4), s.Width(s.Fill)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.lbl_relay") }).
						Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						cnt := len(u.ensureRelayMgr().Servers.Get())
						lbl := app.T("mydesk.relay.manage_btn")
						if cnt > 0 {
							lbl = fmt.Sprintf("%s (%d)", lbl, cnt)
						}
						GhostPillButton(lbl, app.TP("mydesk.relay.mgr_title"), cnt > 0, func() {
							app.OpenMyDeskRelayManagerModal()
						})
					})
				})

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					mgr := u.ensureRelayMgr()
					servers := mgr.Servers.Get()
					if len(servers) > 0 {
						opts := make([]string, 0, len(servers)+1)
						opts = append(opts, "none")
						labels := map[string]string{"none": app.T("mydesk.relay.host_none")}
						for _, srv := range servers {
							opts = append(opts, srv.ID)
							labels[srv.ID] = formatRelayOptionLabel(srv)
						}
						curID := mgr.ActiveHostRelayID.Get()
						if curID == "" {
							if strings.TrimSpace(u.RelayAddr.Peek()) == "" {
								curID = "none"
							} else if def, ok := findDefaultRelayServer(servers); ok {
								curID = def.ID
							}
						}
						selSig := ui.NewSignal(curID)
						ui.SelectNamed(selSig, opts, func(v string) string {
							if l, ok := labels[v]; ok {
								return l
							}
							return v
						}).OnChange(func() {
							app.UseMyDeskRelayForLocalHost(selSig.Peek())
						}).Style(s.Width(s.Fill), s.MinWidth(0))
					} else {
						ui.Text(app.T("mydesk.relay.host_unbound_hint")).
							Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))
					}
				})
			})

			// MyDesk errors surface via bottom-right Toast (zero Toolkit layout distortion).

			// 6. Active Host Server Live Status (Clean IP-free summary) & 1-Click Share URI Copy
			ui.Show(u.Running, func() {
				ui.Column().Style(
					s.Padding(7, 8),
					s.Radius(5),
					s.Background(s.Palette.Surface),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Success),
					s.Gap(4),
					s.Width(s.Fill),
					s.MinWidth(0),
				).Children(func() {
					ui.Text(u.StatsBadge).
						Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Success), s.SingleLine(true), s.Width(s.Fill))

					ui.Show(func() bool { return strings.TrimSpace(u.RelayAddr.Get()) != "" }, func() {
						ui.Dynamic(func() {
							rConn := u.RelayConnected.Get()
							rErr := strings.TrimSpace(u.RelayError.Get())
							txt := "○ " + app.T("mydesk.relay_connecting")
							fg := s.Palette.Accent
							if rConn {
								txt = "● " + app.T("mydesk.relay_online")
								fg = s.Palette.Success
							} else if rErr != "" {
								fg = s.Palette.Danger
							}
							ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
								ui.Text(txt).Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(fg), s.SingleLine(true))
								if !rConn && rErr != "" {
									ui.Text("! "+app.T("mydesk.relay_lost_inline")).
										Style(s.Font("monospace"), s.FontSize(9.5), s.TextColor(s.Palette.Danger), s.SingleLine(true))
								}
							})
						})
					})

					ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Show(func() bool { return u.DirectURI.Get() != "" }, func() {
							GhostPillButton(app.T("mydesk.copy_direct"), app.TP("mydesk.copy_direct"), true, func() {
								link := u.DirectURI.Peek()
								app.CopyTextToClipboard(link)
								app.StatusBanner.Set(app.TP("webshare.copied"))
							})
						})
						ui.Show(func() bool { return u.RelayURI.Get() != "" }, func() {
							GhostPillButton(app.T("mydesk.copy_relay_uri"), app.TP("mydesk.copy_relay_uri"), true, func() {
								link := u.RelayURI.Peek()
								app.CopyTextToClipboard(link)
								app.StatusBanner.Set(app.TP("webshare.copied"))
							})
						})
						GhostPillButton(app.T("mydesk.push_clip_host"), app.TP("mydesk.push_clip_host"), false, func() {
							app.BroadcastHostClipboardToMyDesk()
						})
					})

					// Live Connected Viewers Audit & 1-Click Kick List (omits redundant raw endpoint IP)
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						vList := u.ConnectedViewers.Get()
						if len(vList) == 0 {
							return
						}
						ui.Column().Style(s.Width(s.Fill), s.Gap(3), s.Padding(3, 0, 0, 0)).Children(func() {
							ui.Text(fmt.Sprintf("%s (%d)", app.T("mydesk.viewers_title"), len(vList))).
								Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.TextMuted))
							for _, item := range vList {
								vw := item
								modeLbl := app.T("mydesk.mode_ctrl")
								modeCol := s.Palette.Success
								if vw.ViewOnly {
									modeLbl = app.T("mydesk.mode_view")
									modeCol = s.Palette.TextMuted
								}
								ui.Row().Style(
									s.Width(s.Fill),
									s.Padding(4, 6),
									s.Gap(5),
									s.Align(s.Center),
									s.Radius(4),
									s.Background(s.Palette.Background),
									s.BorderWidth(1),
									s.BorderColor(s.Palette.Border),
								).Children(func() {
									ui.Text(modeLbl).Style(s.Font("monospace"), s.FontSize(9), s.FontWeight(s.Bold), s.TextColor(modeCol), s.Shrink(0))
									trBadge := vw.TransportMode
									if trBadge == "" {
										if vw.ViaRelay {
											trBadge = mydesk.TransportTCPRelay
										} else {
											trBadge = mydesk.TransportLANDirectTCP
										}
									}
									ui.Text(fmt.Sprintf("[%s] %s (%.0fms)", trBadge, vw.ClientName, vw.RTTMillis)).
										Style(s.Font("monospace"), s.FontSize(9.5), s.SingleLine(true), s.Grow(1), s.MinWidth(0))
									GhostPillButton(app.T("mydesk.btn_kick"), "Disconnect viewer", false, func() {
										app.KickMyDeskViewer(vw.ID)
									}).Label(fmt.Sprintf("Kick viewer %d", vw.ID))
								})
							}
						})
					})
				})
			})
		},
	)
}

// RenderMyDeskIncomingApprovalModal mounts a top-level centered modal popup dialog whenever a remote peer
// requests access to the local MyDesk Host with `RequireApproval` enabled, ensuring the operator always sees
// incoming connection requests immediately regardless of which dock panel or tab is currently focused.
func RenderMyDeskIncomingApprovalModal(app *AppState) {
	if app.MyDeskUI == nil {
		app.MyDeskUI = NewMyDeskUIState()
	}
	u := app.MyDeskUI
	openSig := ui.NewSignal(false)
	tickSig := ui.NewSignal(0)
	c := ui.Current()

	ui.Effect(func() {
		hasPending := len(u.PendingApprovals.Get()) > 0
		if openSig.Peek() != hasPending {
			openSig.Set(hasPending)
		}
	})

	wasOpen := false
	ui.Effect(func() {
		nowOpen := openSig.Get()
		if wasOpen && !nowOpen {
			// If dismissed via Esc or backdrop click while a request is still pending, reject the top request safely.
			if pend := u.PendingApprovals.Peek(); len(pend) > 0 {
				app.ResolveMyDeskApproval(pend[0].ID, mydesk.ApprovalReject)
			}
		}
		wasOpen = nowOpen
	})

	var scheduleTick func()
	var cancelTick func()
	scheduleTick = func() {
		cancelTick = c.After(1*time.Second, func() {
			if len(u.PendingApprovals.Peek()) > 0 {
				tickSig.Update(func(v int) int { return v + 1 })
			}
			scheduleTick()
		})
	}
	scheduleTick()
	ui.OnCleanup(func() {
		if cancelTick != nil {
			cancelTick()
		}
	})

	ui.DialogBase(openSig, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		panel.Style(
			s.Width(468),
			s.MaxWidth(s.Percent(94)),
			s.Padding(16, 18),
			s.Radius(8),
			s.Background(s.Palette.Surface),
			s.BorderWidth(1.5),
			s.BorderColor(s.Palette.Warning),
			s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.45)}),
		)

		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = tickSig.Get()
			pendList := u.PendingApprovals.Get()
			if len(pendList) == 0 {
				return
			}
			req := pendList[0]
			elapsedSec := int(time.Since(req.RequestedAt).Seconds())
			remainSec := max(0, 30-elapsedSec)

			chanBadge := app.T("mydesk.approval_chan_lan")
			if req.ViaRelay {
				chanBadge = app.T("mydesk.approval_chan_relay")
			}
			if ep := strings.TrimSpace(req.RemoteEndpoint); ep != "" && !strings.EqualFold(ep, "Relay") {
				chanBadge += " · " + ep
			}

			ui.Column().Style(s.Gap(12), s.Width(s.Fill)).Children(func() {
				// Header
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
						ui.Icon(IconShield).Style(s.Width(17), s.Height(17), s.TextColor(s.Palette.Warning), s.Shrink(0))
						title := app.T("mydesk.approval_modal_title")
						if len(pendList) > 1 {
							title = fmt.Sprintf("%s (1/%d)", title, len(pendList))
						}
						ui.Text(title).Style(s.FontSize(14.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Text), s.SingleLine(true))
					})
					GhostIconButton(IconClose, app.TP("mydesk.btn_reject"), false, func() {
						app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalReject)
					})
				})

				ui.Text(app.T("mydesk.approval_modal_desc")).
					Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

				// Peer Identity & Countdown Card
				ui.Column().Style(
					s.Width(s.Fill),
					s.Padding(10, 12),
					s.Gap(6),
					s.Radius(6),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
				).Children(func() {
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("mydesk.approval_peer_lbl")).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						ui.Text(req.ClientName).
							Style(s.Font("monospace"), s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Palette.Accent), s.SingleLine(true))
					})
					ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Text(app.T("mydesk.approval_chan_lbl")).
							Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Shrink(0))
						ui.Text(chanBadge).
							Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text), s.SingleLine(true))
					})
					ui.Row().Style(s.Justify(s.End), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.Text(fmt.Sprintf(app.T("mydesk.approval_timeout_fmt"), remainSec)).
							Style(s.Font("monospace"), s.FontSize(10.5), s.TextColor(s.Palette.Warning))
					})
				})

				// Permission Action Buttons
				ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
					ui.Row().Style(s.Gap(8), s.Wrap(true), s.Justify(s.End), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
						ui.ButtonBase().
							Label(app.T("mydesk.btn_reject")).
							OnClick(func() {
								app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalReject)
							}).
							Style(
								s.Height(28),
								s.Padding(0, 12),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Radius(4),
								s.Background(s.Palette.Danger.Alpha(0.14)),
								s.BorderWidth(1),
								s.BorderColor(s.Palette.Danger),
								s.TextColor(s.Palette.Danger),
								s.Hover(s.Background(s.Palette.Danger.Alpha(0.24))),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Text(app.T("mydesk.btn_reject")).Style(s.FontSize(11.5), s.FontWeight(s.Semibold), s.SingleLine(true))
							})

						ui.Button(app.T("mydesk.btn_approve_view_safe")).OnClick(func() {
							app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalViewOnly)
						})
						ui.Button(app.T("mydesk.btn_approve_input")).OnClick(func() {
							app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalControlOnly)
						})
						ui.PrimaryButton(app.T("mydesk.btn_approve_files")).OnClick(func() {
							app.ResolveMyDeskApproval(req.ID, mydesk.ApprovalControlAndFiles)
						})
					})
				})
			})
		})
	})
}

// BuildMyDeskServiceHostFileConfig snapshots the current UI settings into a `mydesk.ServiceHostFileConfig`
// suitable for the unattended `LocalSystem` Windows Service (`myterm-mydesk-svc`).
func (a *AppState) BuildMyDeskServiceHostFileConfig() mydesk.ServiceHostFileConfig {
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	return mydesk.ServiceHostFileConfig{
		BindAddr:       strings.TrimSpace(u.BindAddr.Peek()),
		DeviceID:       strings.TrimSpace(u.DeviceID.Peek()),
		AccessPassword: strings.TrimSpace(u.AccessPassword.Peek()),
		AllowInput:     true,
		AllowFiles:     u.AllowFiles.Peek(),
		AllowShell:     u.AllowShell.Peek(),
		// Unattended lock-screen (`Winlogon`) and disconnected-3389 connections rely on E2EE Access Password authentication
		// because no interactive operator can click a desktop approval popup on a locked screen.
		RequireApproval:      false,
		AllowMultipleViewers: u.AllowMultiViewers.Peek(),
		AutoConsoleHandoff:   u.AutoConsoleHandoff.Peek(),
		PreferUDPP2P:         u.PreferUDPP2P.Peek(),
		SharedRootDir:        strings.TrimSpace(u.SharedRootDir.Peek()),
		SourceDisplay:        strings.TrimSpace(u.SourceDisplay.Peek()),
		QualityMode:          strings.TrimSpace(u.QualityMode.Peek()),
		TargetFPS:            max(15, u.TargetFPS.Peek()),
		RelayAddr:            strings.TrimSpace(u.RelayAddr.Peek()),
		RelayToken:           strings.TrimSpace(u.RelayToken.Peek()),
		DiscoveryPort:        u.DiscoveryPort,
	}
}

// SyncMyDeskWindowsServiceConfigIfInstalled updates `mydesk_service.json` when `myterm-mydesk-svc` is installed.
func (a *AppState) SyncMyDeskWindowsServiceConfigIfInstalled() {
	if a == nil || a.MyDeskUI == nil || !a.MyDeskUI.WinServiceInstalled.Peek() {
		return
	}
	_ = mydesk.SaveMyDeskServiceConfigFile(mydesk.DefaultMyDeskServiceConfigPath(), a.BuildMyDeskServiceHostFileConfig())
}

// HandoffMyDeskToConsoleAsync transfers the current Windows RDP (`3389`) session back to the physical/virtual `console`.
func (a *AppState) HandoffMyDeskToConsoleAsync() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	go func() {
		var err error
		if a.MyDeskHost != nil {
			err = a.MyDeskHost.AttemptConsoleSessionHandoff()
		} else {
			err = mydesk.HandoffSessionToConsole(0)
		}
		a.PostUI(func() {
			if err != nil {
				u.ErrorText.Set(err.Error())
				a.ToastError("MyDesk", err.Error())
				a.StatusBanner.Set(err.Error())
			} else {
				u.ErrorText.Set("")
				a.StatusBanner.Set(a.TP("mydesk.handoff_console_ok"))
			}
		})
	}()
}

// InstallMyDeskWindowsServiceAsync installs and starts the `LocalSystem` Windows Service (`myterm-mydesk-svc`),
// stopping any user-mode `MyDeskHost` listener first so TCP/UDP port `21119` transitions cleanly to the service worker.
func (a *AppState) InstallMyDeskWindowsServiceAsync() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	wasRunning := u.Running.Peek()
	if wasRunning {
		a.StopMyDeskHost()
	}
	cfg := a.BuildMyDeskServiceHostFileConfig()
	go func() {
		err := a.installAndStartMyDeskWinService(cfg)
		st := a.queryMyDeskWinServiceStatus()
		a.PostUI(func() {
			u.WinServiceInstalled.Set(st.Installed)
			u.WinServiceRunning.Set(st.Running)
			if err != nil {
				u.ErrorText.Set(err.Error())
				a.ToastError("MyDesk", err.Error())
				if wasRunning {
					_ = a.StartMyDeskHost()
				}
			} else {
				u.ErrorText.Set("")
				a.StatusBanner.Set(a.TP("mydesk.svc_installed_msg"))
			}
		})
	}()
}

// UninstallMyDeskWindowsServiceAsync stops and removes `myterm-mydesk-svc` from the Windows SCM.
func (a *AppState) UninstallMyDeskWindowsServiceAsync() {
	if a == nil {
		return
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	u := a.MyDeskUI
	go func() {
		err := a.stopAndUninstallMyDeskWinService()
		st := a.queryMyDeskWinServiceStatus()
		a.PostUI(func() {
			u.WinServiceInstalled.Set(st.Installed)
			u.WinServiceRunning.Set(st.Running)
			if err != nil {
				u.ErrorText.Set(err.Error())
				a.ToastError("MyDesk", err.Error())
			} else {
				u.ErrorText.Set("")
				a.StatusBanner.Set(a.TP("mydesk.svc_uninstalled_msg"))
			}
		})
	}()
}

// MyDeskDebugLevel reactively reads the active ssh -v style MyDesk protocol debug verbosity ([0..3]).
func (a *AppState) MyDeskDebugLevel() int {
	if a == nil {
		return mydesk.GlobalDebugLevel()
	}
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	if a.MyDeskUI.DebugLevel == nil {
		a.MyDeskUI.DebugLevel = ui.NewSignal(mydesk.GlobalDebugLevel())
	}
	return a.MyDeskUI.DebugLevel.Get()
}

// SetMyDeskDebugLevel updates both the process-wide `mydesk` tracer level and the reactive UI signal.
func (a *AppState) SetMyDeskDebugLevel(level int) int {
	mydesk.SetGlobalDebugLevel(level)
	eff := mydesk.GlobalDebugLevel()
	if a != nil {
		if a.MyDeskUI == nil {
			a.MyDeskUI = NewMyDeskUIState()
		}
		if a.MyDeskUI.DebugLevel == nil {
			a.MyDeskUI.DebugLevel = ui.NewSignal(eff)
		} else {
			a.MyDeskUI.DebugLevel.Set(eff)
		}
	}
	return eff
}

// CycleMyDeskDebugLevel advances MyDesk protocol trace verbosity (`OFF -> -v -> -vv -> -vvv -> OFF`).
func (a *AppState) CycleMyDeskDebugLevel() int {
	cur := mydesk.GlobalDebugLevel()
	next := (cur + 1) % 4
	return a.SetMyDeskDebugLevel(next)
}

// MyDeskDebugPillLabel returns the localized pill label for `level` (`Debug: OFF` or `Debug: -v` / `-vv` / `-vvv`).
func (a *AppState) MyDeskDebugPillLabel(level int) string {
	switch level {
	case 1:
		return "Debug: -v"
	case 2:
		return "Debug: -vv"
	case 3:
		return "Debug: -vvv"
	default:
		if a != nil {
			return a.T("desk.debug_off")
		}
		return "Debug: OFF"
	}
}
