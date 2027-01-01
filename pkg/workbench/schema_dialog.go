// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file schema_dialog.go
 * @brief Schema-driven categorized New Connection dialog with custom display name and target folder picker.
 * @ingroup workbench
 */
package workbench

import (
	"crypto/tls"
	"fmt"
	"net"
	"strconv"
	"strings"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/adb"
	"myterm/pkg/framer"
	"myterm/pkg/hdc"
	"myterm/pkg/ipmi"
	"myterm/pkg/k8sproto"
	"myterm/pkg/mydesk"
	"myterm/pkg/protocol"
)

// NewConnDialogState holds reactive signals for the Schema-driven "New Connection" dialog,
// organized into 4 clean protocol categories (Remote Shell | Graphical Desktop | File Transfer | Raw Packet)
// plus capability-gated tabs (Connection | Framing & CRC | Proxy & TLS) inside an unclamped 680px DialogBase.
type NewConnDialogState struct {
	App *AppState
	Reg *protocol.ProtocolRegistry

	SelectedCategory  *ui.Signal[string] // "shell", "desktop", "vfs", "raw"
	ActiveSection     *ui.Signal[string] // "basic", "framing", "proxy"
	SessionTitle      *ui.Signal[string]
	TargetFolder      *ui.Signal[string]
	SelectedDriver    *ui.Signal[string]
	SelectedScheme    *ui.Signal[string]
	InitialView       *ui.Signal[string]
	SaveBookmark      *ui.Signal[bool]
	EditingBookmarkID *ui.Signal[string] // Non-empty when editing an existing saved Bookmark
	ValidationErr     *ui.Signal[string]

	// Transport Chaining (Direct / SOCKS5 / Active SSH Session Jump / TLS Wrapper)
	ProxyMode     *ui.Signal[string] // "direct", "socks5", or "ssh-tab:<tabID>"
	SOCKS5Addr    *ui.Signal[string]
	SOCKS5User    *ui.Signal[string]
	SOCKS5Pass    *ui.Signal[string]
	WrapTLS       *ui.Signal[bool]
	TLSSkipVerify *ui.Signal[bool]

	// Unified scheme-independent Network Route & Tunnel state (preserved across protocol tab switches)
	RouteMode          *ui.Signal[string]
	RouteWGProfileID   *ui.Signal[string]
	RouteSSHBookmarkID *ui.Signal[string]
	RouteSSHJumpSpec   *ui.Signal[string]
	RouteChainID       *ui.Signal[string]
	RouteProxyProto    *ui.Signal[string]
	RouteProxyHost     *ui.Signal[string]
	RouteProxyPort     *ui.Signal[string]
	RouteProxyUser     *ui.Signal[string]
	RouteProxyPass     *ui.Signal[string]
	RouteProxyAuthOpen *ui.Signal[bool]
	RouteSecondaryOpen *ui.Signal[bool]
	RouteSecondaryMode *ui.Signal[string]
	RouteSecondarySpec *ui.Signal[string]

	// Collapsible Advanced & Pre-Connect options (scheme-independent)
	AdvancedOpen        *ui.Signal[bool]
	PreConnectWOLMAC    *ui.Signal[string]
	PreConnectWOLBcast  *ui.Signal[string]
	PreConnectPortKnock *ui.Signal[string]

	SerialPicker *SerialPickerState

	strSignals   map[string]*ui.Signal[string]
	boolSignals  map[string]*ui.Signal[bool]
	initNS       map[string]bool
	framerSchema protocol.ConfigSchema
}

func NewConnDialogStateFor(reg *protocol.ProtocolRegistry) *NewConnDialogState {
	drivers := reg.List()
	firstDriver := ""
	firstScheme := ""
	for _, m := range drivers {
		if m.Name == "ssh" {
			firstDriver = m.Name
			if len(m.Schemes) > 0 {
				firstScheme = m.Schemes[0]
			}
			break
		}
	}
	if firstDriver == "" && len(drivers) > 0 {
		firstDriver = drivers[0].Name
		if len(drivers[0].Schemes) > 0 {
			firstScheme = drivers[0].Schemes[0]
		}
	}
	initCaps := CapabilitiesForDriver(firstDriver, firstScheme)
	initFam := FamilyForDriver(firstDriver)

	st := &NewConnDialogState{
		Reg:               reg,
		SelectedCategory:  ui.NewSignal(string(initFam)),
		ActiveSection:     ui.NewSignal("basic"),
		SessionTitle:      ui.NewSignal(""),
		TargetFolder:      ui.NewSignal(""),
		SelectedDriver:    ui.NewSignal(firstDriver),
		SelectedScheme:    ui.NewSignal(firstScheme),
		InitialView:       ui.NewSignal(string(initCaps.DefaultView)),
		SaveBookmark:      ui.NewSignal(true),
		EditingBookmarkID: ui.NewSignal(""),
		ValidationErr:     ui.NewSignal(""),
		ProxyMode:         ui.NewSignal("direct"),
		SOCKS5Addr:        ui.NewSignal("127.0.0.1:1080"),
		SOCKS5User:        ui.NewSignal(""),
		SOCKS5Pass:        ui.NewSignal(""),
		WrapTLS:           ui.NewSignal(false),
		TLSSkipVerify:     ui.NewSignal(true),
		SerialPicker:      NewSerialPickerState(),
		strSignals:        make(map[string]*ui.Signal[string]),
		boolSignals:       make(map[string]*ui.Signal[bool]),
		initNS:            make(map[string]bool),
		framerSchema:      framer.Schema(),
	}

	st.initRouteSignals()
	return st
}

// SelectCategory switches the connection category pill and selects its primary driver
// so Remote Shells, Graphical Desktop, File Transfer, and Raw Sockets stay cleanly separated.
func (d *NewConnDialogState) SelectCategory(fam ConnFamily) {
	d.SelectedCategory.Set(string(fam))
	d.ValidationErr.Set("")
	drivers := DriversInFamily(d.Reg, fam)
	if len(drivers) == 0 {
		return
	}
	curDrv := d.SelectedDriver.Peek()
	if FamilyForDriver(curDrv) != fam {
		d.SelectedDriver.Set(drivers[0])
		if drv, ok := d.Reg.DriverByName(drivers[0]); ok && len(drv.Meta().Schemes) > 0 {
			d.SelectedScheme.Set(drv.Meta().Schemes[0])
		}
	}
}

func (d *NewConnDialogState) ensureNamespaceInit(ns string) {
	if d == nil || ns == "" || d.initNS[ns] {
		return
	}
	if d.initNS == nil {
		d.initNS = make(map[string]bool)
	}
	if ns == "framer" {
		d.initNS[ns] = true
		d.initSchemaSignals(ns, d.framerSchema)
		return
	}
	if d.Reg != nil {
		if drv, ok := d.Reg.DriverByName(ns); ok {
			d.initNS[ns] = true
			d.initSchemaSignals(ns, drv.Schema())
		}
	}
}

func (d *NewConnDialogState) initSchemaSignals(ns string, schema protocol.ConfigSchema) {
	if d.initNS != nil {
		d.initNS[ns] = true
	}
	for _, f := range schema.Fields {
		k := ns + ":" + f.Key
		if f.Type == protocol.FieldBool {
			defBool, _ := f.Default.(bool)
			d.boolSignals[k] = ui.NewSignal(defBool)
		} else {
			defStr := ""
			if f.Default != nil {
				defStr = fmt.Sprint(f.Default)
			}
			d.strSignals[k] = ui.NewSignal(defStr)
		}
	}
}

func (d *NewConnDialogState) strSig(ns, key string) *ui.Signal[string] {
	d.ensureNamespaceInit(ns)
	k := ns + ":" + key
	if sig, ok := d.strSignals[k]; ok {
		return sig
	}
	sig := ui.NewSignal("")
	d.strSignals[k] = sig
	return sig
}

func (d *NewConnDialogState) boolSig(ns, key string) *ui.Signal[bool] {
	d.ensureNamespaceInit(ns)
	k := ns + ":" + key
	if sig, ok := d.boolSignals[k]; ok {
		return sig
	}
	sig := ui.NewSignal(false)
	d.boolSignals[k] = sig
	return sig
}

func (d *NewConnDialogState) SnapshotConfig(ns string, schema protocol.ConfigSchema) protocol.ConfigMap {
	cfg := make(protocol.ConfigMap, len(schema.Fields))
	for _, f := range schema.Fields {
		if f.Type == protocol.FieldBool {
			cfg[f.Key] = d.boolSig(ns, f.Key).Get()
		} else {
			val := strings.TrimSpace(d.strSig(ns, f.Key).Get())
			if val != "" {
				cfg[f.Key] = val
			}
		}
	}
	return cfg
}

func (d *NewConnDialogState) activeCapabilities() SessionCapabilities {
	drvName := d.SelectedDriver.Get()
	scheme := d.SelectedScheme.Get()
	if drv, ok := d.Reg.DriverByName(drvName); ok {
		scheme = resolveValidScheme(drv.Meta().Schemes, scheme)
	}
	exp := d.App != nil && d.App.ExperimentalEnabled()
	return FilterCapabilitiesForMode(CapabilitiesForDriver(drvName, scheme), exp)
}

// ResetForNewConnection scrubs all previously typed connection parameters, credentials, proxy options,
// serial picker inputs, titles, and validation errors back to clean schema defaults so opening the
// New Connection dialog never suffers from stale-field pollution from an earlier session or bookmark edit.
func (d *NewConnDialogState) ResetForNewConnection(targetFolder string) {
	if d == nil || d.Reg == nil {
		return
	}
	drivers := d.Reg.List()
	firstDriver := ""
	firstScheme := ""
	for _, m := range drivers {
		if d.initNS[m.Name] {
			if drv, ok := d.Reg.DriverByName(m.Name); ok {
				d.resetSchemaDefaults(m.Name, drv.Schema())
			}
		}
		if m.Name == "ssh" {
			firstDriver = m.Name
			if len(m.Schemes) > 0 {
				firstScheme = m.Schemes[0]
			}
		}
	}
	if firstDriver == "" && len(drivers) > 0 {
		firstDriver = drivers[0].Name
		if len(drivers[0].Schemes) > 0 {
			firstScheme = drivers[0].Schemes[0]
		}
	}
	if d.initNS["framer"] {
		d.resetSchemaDefaults("framer", d.framerSchema)
	}

	initCaps := CapabilitiesForDriver(firstDriver, firstScheme)
	initFam := FamilyForDriver(firstDriver)
	d.EditingBookmarkID.Set("")
	d.ValidationErr.Set("")
	d.SelectedCategory.Set(string(initFam))
	d.SelectedDriver.Set(firstDriver)
	d.SelectedScheme.Set(firstScheme)
	d.InitialView.Set(string(initCaps.DefaultView))
	d.ActiveSection.Set("basic")
	d.SessionTitle.Set("")
	d.TargetFolder.Set(NormalizeFolderPath(targetFolder))
	d.SaveBookmark.Set(true)
	d.ProxyMode.Set("direct")
	d.SOCKS5Addr.Set("127.0.0.1:1080")
	d.SOCKS5User.Set("")
	d.SOCKS5Pass.Set("")
	d.WrapTLS.Set(false)
	d.TLSSkipVerify.Set(true)
	d.ResetRouteState()

	if d.App != nil {
		mgr := d.App.ensureMyDeskRelayMgr()
		mgr.NewConnMode.Set(myDeskModeRelayID)
		d.App.SyncSelectedRelayIntoNewConnDraft(d)
	}
	if sp := d.SerialPicker; sp != nil {
		sp.TargetMode.Set("local")
		sp.RemoteHost.Set("")
		sp.RemotePort.Set("22")
		sp.RemoteUser.Set("root")
		sp.RemotePass.Set("")
		sp.RemoteKeyFile.Set("")
		sp.UseSudo.Set(false)
		sp.ManualPathOpen.Set(false)
	}
}

// OpenNewConnectionDialog resets all draft fields to clean defaults (pre-targeting the active focused Explorer folder if drilled in) and opens the New Connection modal.
func (a *AppState) OpenNewConnectionDialog() {
	if a != nil {
		if focusVal := strings.TrimSpace(a.ExplorerFocusFolderSignal().Peek()); focusVal != "" {
			fp, fam, isProto := DecodeExplorerFocus(focusVal)
			if isProto {
				a.OpenNewConnectionDialogInFolderAndFamily(fp, fam)
				return
			}
			a.OpenNewConnectionDialogInFolder(fp)
			return
		}
	}
	a.OpenNewConnectionDialogInFolder("")
}

// OpenNewConnectionDialogInFolder resets all draft fields to clean defaults, pre-selects `folder`, and opens the New Connection modal.
func (a *AppState) OpenNewConnectionDialogInFolder(folder string) {
	if a == nil {
		return
	}
	if a.HasKeyringState() {
		a.KeyringState().ConnBoundKeyringID.Set("")
	}
	if a.DraftState != nil {
		a.DraftState.ResetForNewConnection(folder)
	}
	a.NewConnOpen.Set(true)
}

func (d *NewConnDialogState) resetSchemaDefaults(ns string, schema protocol.ConfigSchema) {
	for _, f := range schema.Fields {
		if f.Type == protocol.FieldBool {
			defBool, _ := f.Default.(bool)
			d.boolSig(ns, f.Key).Set(defBool)
		} else {
			defStr := ""
			if f.Default != nil {
				defStr = fmt.Sprint(f.Default)
			}
			d.strSig(ns, f.Key).Set(defStr)
		}
	}
}

func (d *NewConnDialogState) populateSchemaFromMap(ns string, schema protocol.ConfigSchema, cfg protocol.ConfigMap) {
	d.resetSchemaDefaults(ns, schema)
	for _, f := range schema.Fields {
		raw, exists := cfg[f.Key]
		if !exists || raw == nil {
			continue
		}
		if f.Type == protocol.FieldBool {
			d.boolSig(ns, f.Key).Set(cfg.Bool(f.Key))
		} else {
			d.strSig(ns, f.Key).Set(cfg.String(f.Key))
		}
	}
}

// OpenEditConnectionDialog loads all saved protocol parameters, credentials, view mode, folder,
// and framing settings from an existing Bookmark into the Multi-Protocol Connection Dialog for in-place editing.
func (a *AppState) OpenEditConnectionDialog(bm Bookmark) bool {
	if a == nil || a.DraftState == nil || bm.ID == "" || bm.URI == "shell://local" {
		return false
	}
	d := a.DraftState
	if hdc.IsHDCURI(bm.URI) && a.LoadHDCBookmarkIntoDialog(bm) {
		scheme := ExtractURIScheme(bm.URI)
		caps := CapabilitiesForURI(bm.URI)
		d.SelectedCategory.Set(string(FamilyDevice))
		d.SelectedDriver.Set("hdc")
		d.SelectedScheme.Set(scheme)
		d.InitialView.Set(string(caps.SanitizeView(bm.DefaultMode)))
		d.EditingBookmarkID.Set(bm.ID)
		d.SessionTitle.Set(bm.Name)
		d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
		d.SaveBookmark.Set(true)
		d.ValidationErr.Set("")
		d.ActiveSection.Set("basic")
		a.NewConnOpen.Set(true)
		return true
	}
	if adb.IsADBURI(bm.URI) && a.LoadADBBookmarkIntoDialog(bm) {
		scheme := ExtractURIScheme(bm.URI)
		caps := CapabilitiesForURI(bm.URI)
		d.SelectedCategory.Set(string(FamilyDevice))
		d.SelectedDriver.Set("adb")
		d.SelectedScheme.Set(scheme)
		d.InitialView.Set(string(caps.SanitizeView(bm.DefaultMode)))
		d.EditingBookmarkID.Set(bm.ID)
		d.SessionTitle.Set(bm.Name)
		d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
		d.SaveBookmark.Set(true)
		d.ValidationErr.Set("")
		d.ActiveSection.Set("basic")
		a.NewConnOpen.Set(true)
		return true
	}
	if ipmi.IsIPMIURI(bm.URI) && a.LoadIPMIBookmarkIntoDialog(bm) {
		d.SelectedCategory.Set(string(FamilyVirt))
		d.SelectedDriver.Set("ipmi")
		d.SelectedScheme.Set(ExtractURIScheme(bm.URI))
		d.InitialView.Set(string(ViewModeVT))
		d.EditingBookmarkID.Set(bm.ID)
		d.SessionTitle.Set(bm.Name)
		d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
		d.SaveBookmark.Set(true)
		d.ValidationErr.Set("")
		a.NewConnOpen.Set(true)
		return true
	}
	if k8sproto.IsK8sURI(bm.URI) && a.LoadK8sBookmarkIntoDialog(bm) {
		d.SelectedCategory.Set(string(FamilyVirt))
		d.SelectedDriver.Set("k8s")
		d.SelectedScheme.Set(ExtractURIScheme(bm.URI))
		d.InitialView.Set(string(ViewModeVT))
		d.EditingBookmarkID.Set(bm.ID)
		d.SessionTitle.Set(bm.Name)
		d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
		d.SaveBookmark.Set(true)
		d.ValidationErr.Set("")
		a.NewConnOpen.Set(true)
		return true
	}
	if IsVSphereScheme(bm.URI) && a.LoadVSphereBookmarkIntoDialog(bm) {
		d.SelectedCategory.Set(string(FamilyVirt))
		d.SelectedDriver.Set("vsphere")
		d.SelectedScheme.Set(ExtractURIScheme(bm.URI))
		d.InitialView.Set(string(ViewModeVT))
		d.EditingBookmarkID.Set(bm.ID)
		d.SessionTitle.Set(bm.Name)
		d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
		d.SaveBookmark.Set(true)
		d.ValidationErr.Set("")
		a.NewConnOpen.Set(true)
		return true
	}
	if IsPVEScheme(bm.URI) && a.LoadPVEBookmarkIntoDialog(bm) {
		scheme := ExtractURIScheme(bm.URI)
		d.SelectedCategory.Set(string(FamilyVirt))
		d.SelectedDriver.Set("pve")
		d.SelectedScheme.Set(scheme)
		d.InitialView.Set(string(ViewModeVT))
		d.SessionTitle.Set(bm.Name)
		d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
		d.SaveBookmark.Set(true)
		d.EditingBookmarkID.Set(bm.ID)
		d.ValidationErr.Set("")
		d.ActiveSection.Set("basic")
		a.NewConnOpen.Set(true)
		return true
	}
	scheme, parsedCfg, err := protocol.ParseURI(bm.URI)
	if err != nil {
		a.StatusBanner.Set("Cannot parse saved connection URI: " + err.Error())
		return false
	}
	drv, ok := d.Reg.DriverByScheme(scheme)
	if !ok {
		a.StatusBanner.Set("Unknown protocol scheme in bookmark: " + scheme)
		return false
	}
	drvName := drv.Meta().Name
	schema := drv.Schema()

	d.populateSchemaFromMap(drvName, schema, parsedCfg)
	if len(bm.FramerCfg) > 0 {
		d.populateSchemaFromMap("framer", d.framerSchema, bm.FramerCfg)
	} else {
		d.resetSchemaDefaults("framer", d.framerSchema)
	}

	if drvName == "libvirt" {
		if parsedLV, pErr := ParseLibvirtConnectionURI(bm.URI); pErr == nil {
			aux := a.ensureKVMAux()
			if parsedLV.SSHBookmarkID != "" {
				aux.ConnHostMode.Set("saved_ssh")
				aux.ConnSavedSSHID.Set(parsedLV.SSHBookmarkID)
			} else if parsedLV.IsSSH {
				aux.ConnHostMode.Set("custom_ssh")
				aux.ConnSSHHost.Set(parsedLV.SSHHost)
				aux.ConnSSHPort.Set(strconv.Itoa(parsedLV.SSHPort))
				aux.ConnSSHUser.Set(parsedLV.SSHUser)
				aux.ConnSSHPass.Set(parsedLV.SSHPassword)
			} else if parsedLV.DriverMode == "session" {
				aux.ConnHostMode.Set("local_session")
			} else {
				aux.ConnHostMode.Set("local_system")
			}
			aux.ConnVMTarget.Set(parsedLV.VMName)
			aux.ConnViewMode.Set(parsedLV.View)
			aux.ConnAutoStart.Set(parsedLV.AutoStartVM)
			aux.ConnGuestUser.Set(parsedLV.GuestUser)
		}
	}
	if drvName == "serial" && d.SerialPicker != nil {
		if strings.EqualFold(scheme, "serial-ssh") {
			d.SerialPicker.TargetMode.Set("custom-ssh")
			d.SerialPicker.RemoteHost.Set(parsedCfg.String("host"))
			if p := parsedCfg.String("port"); p != "" {
				d.SerialPicker.RemotePort.Set(p)
			} else {
				d.SerialPicker.RemotePort.Set("22")
			}
			if u := parsedCfg.String("user"); u != "" {
				d.SerialPicker.RemoteUser.Set(u)
			}
			d.SerialPicker.RemotePass.Set(parsedCfg.String("password"))
			d.SerialPicker.RemoteKeyFile.Set(parsedCfg.String("key_file"))
			d.SerialPicker.UseSudo.Set(parsedCfg.Bool("sudo"))
		} else {
			d.SerialPicker.TargetMode.Set("local")
			d.SerialPicker.UseSudo.Set(false)
		}
	}

	fam := FamilyForDriver(drvName)
	caps := CapabilitiesForDriver(drvName, scheme)
	d.SelectedCategory.Set(string(fam))
	d.SelectedDriver.Set(drvName)
	d.SelectedScheme.Set(scheme)
	d.InitialView.Set(string(caps.SanitizeView(bm.DefaultMode)))
	d.SessionTitle.Set(bm.Name)
	d.TargetFolder.Set(NormalizeFolderPath(bm.Folder))
	d.SaveBookmark.Set(true)
	d.ProxyMode.Set("direct")
	d.WrapTLS.Set(false)
	d.ParseRouteFromConfig(parsedCfg)
	d.ActiveSection.Set("basic")
	d.ValidationErr.Set("")
	a.KeyringState().ConnBoundKeyringID.Set(strings.TrimSpace(parsedCfg.String("keyring_id")))
	if drvName == "mydesk" {
		mgr := a.ensureMyDeskRelayMgr()
		rAddr := mydesk.NormalizeRelayAddr(parsedCfg.String("relay"))
		if rAddr != "" {
			mgr.NewConnMode.Set(myDeskModeRelayID)
			for _, srv := range mgr.Servers.Peek() {
				if strings.EqualFold(srv.Addr, rAddr) {
					mgr.SelectedConnectRelayID.Set(srv.ID)
					break
				}
			}
		} else {
			mgr.NewConnMode.Set(myDeskModeLANDirect)
		}
	}
	d.EditingBookmarkID.Set(bm.ID)
	a.NewConnOpen.Set(true)
	return true
}

// RenderNewConnectionDialog mounts the spacious 680px categorized multi-protocol connection creator using ui.DialogBase.
func RenderNewConnectionDialog(app *AppState) {
	d := app.DraftState

	MountNewConnS3ReactiveSync(d)
	RegisterWorkbenchProxyMiddlewares(app)

	// Keep SelectedCategory automatically aligned whenever SelectedDriver is set programmatically!
	ui.Effect(func() {
		drvName := d.SelectedDriver.Get()
		wantFam := string(FamilyForDriver(drvName))
		if d.SelectedCategory.Peek() != wantFam {
			d.SelectedCategory.Set(wantFam)
		}
	})
	// Automatically scrub all draft fields whenever the dialog closes (Submit, Cancel, Close, or Esc)
	// so subsequent New Connection launches NEVER retain stale host/credentials/folder pollution!
	wasDialogOpen := false
	ui.Effect(func() {
		openNow := app.NewConnOpen.Get()
		if wasDialogOpen && !openNow {
			d.ResetForNewConnection("")
		}
		wasDialogOpen = openNow
	})

	smartPasteSig := ui.NewSignal("")

	ui.DialogBase(app.NewConnOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		connFrame := ApplyResizableStudioPanelStyle(app, panel, "conn.title", 820, 0)
		panel.Style(
			s.Padding(12, 16),
			s.MaxHeight(s.Percent(95)),
			s.Overflow(s.Clip),
			s.Shadow(s.BoxShadow{Y: 16, Blur: 42, Color: s.RGBA(0, 0, 0, 0.38)}),
		)

		ui.Column().Style(s.Gap(6), s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0)).Children(func() {
			// Header row with title + ISO 9241-115 progressive-disclosure info popover + close button
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Text(func() string {
						if d.EditingBookmarkID.Get() != "" {
							return app.T("conn.edit_title")
						}
						return app.T("conn.title")
					}).Style(s.FontSize(15.5), s.FontWeight(s.Semibold), s.SingleLine(true))
					InfoHelpPopover(app, func() string {
						if d.EditingBookmarkID.Get() != "" {
							return app.T("conn.edit_subtitle")
						}
						if !app.ExperimentalEnabled() {
							return app.T("conn.subtitle_std")
						}
						return app.T("conn.subtitle")
					})
				})
				ui.Dynamic(func() {
					isMax := connFrame.Maximized.Get()
					ic := IconMaximize
					tip := app.TP("dialog.maximize_tip")
					if isMax {
						ic = IconWinRestore
						tip = app.TP("dialog.restore_tip")
					}
					GhostIconButton(ic, tip, isMax, func() {
						connFrame.Maximized.Update(func(v bool) bool { return !v })
					})
				})
				ui.ButtonBase().
					Label(app.T("conn.close")).
					Tooltip(app.TP("conn.close")+" (Esc)").
					OnClick(func() {
						d.ValidationErr.Set("")
						d.EditingBookmarkID.Set("")
						app.NewConnOpen.Set(false)
					}).
					Style(
						s.Width(26),
						s.Height(26),
						s.Align(s.Center),
						s.Justify(s.Center),
						s.Radius(4),
						s.TextColor(s.Palette.TextMuted),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
					).
					Children(func() {
						ui.Icon(IconClose).Style(s.Width(12), s.Height(12))
					})
			})

			// 1-Line Smart CLI / URI Quick-Parse Bar (ISO 9241-115:2024 low-friction input)
			ui.Show(func() bool { return d.EditingBookmarkID.Get() == "" }, func() {
				applySmart := func() {
					raw := strings.TrimSpace(smartPasteSig.Peek())
					if raw == "" {
						return
					}
					if ApplySmartConnectionToDraft(d, raw) {
						smartPasteSig.Set("")
						app.StatusBanner.Set(app.TP("conn.smart_parsed_msg"))
					}
				}
				ErgonomicSearchInput(
					app,
					smartPasteSig,
					func() string { return app.T("conn.smart_paste_ph") },
					applySmart,
					func() {
						ui.Show(func() bool { return strings.TrimSpace(smartPasteSig.Get()) != "" }, func() {
							GhostPillButton(app.T("conn.smart_apply_btn"), app.TP("conn.smart_apply_btn"), true, applySmart)
						})
					},
				)
			})

			// Connection Category Bar (Core 4 families in Standard Mode; all 6 families when Experimental is enabled)
			ui.Dynamic(func() {
				families := app.VisibleConnFamilies()
				curCat := ConnFamily(d.SelectedCategory.Get())
				ui.Row().Style(
					s.Gap(4),
					s.Padding(3),
					s.Radius(4),
					s.Wrap(true),
					s.Background(s.Palette.Background),
					s.BorderWidth(1),
					s.BorderColor(s.Palette.Border),
					s.Width(s.Fill),
				).Children(func() {
					for _, famItem := range families {
						fam := famItem
						active := curCat == fam
						bg := s.Transparent
						hoverBg := s.Palette.SurfaceHover
						fg := s.Palette.TextMuted
						weight := s.Regular
						if active {
							bg = s.Palette.Accent
							hoverBg = bg
							fg = s.Palette.AccentText
							weight = s.Semibold
						}
						lbl := app.T(FamilyShortKey(fam))
						ui.ButtonBase().
							Label(lbl).
							Tooltip(app.TP(FamilyTitleKey(fam))).
							OnClick(func() {
								d.SelectCategory(fam)
							}).
							Style(
								s.Grow(1),
								s.Basis(0),
								s.MinWidth(68),
								s.Height(26),
								s.Padding(0, 6),
								s.Align(s.Center),
								s.Justify(s.Center),
								s.Radius(3),
								s.Background(bg),
								s.Hover(s.Background(hoverBg)),
								s.Cursor(s.CursorPointer),
							).
							Children(func() {
								ui.Text(lbl).Style(s.FontSize(11.5), s.FontWeight(weight), s.TextColor(fg), s.SingleLine(true))
							})
					}
				})
			})

			// Clear stale validation errors whenever the dialog closes via Escape or backdrop dismiss.
			ui.Watch(app.NewConnOpen.Get, func(open, was bool) {
				if was && !open {
					d.ValidationErr.Set("")
				}
			})

			// Elastic Scrollable Body: wraps protocol selector, section switcher, form fields, and URI preview
			// so top header/category bar and bottom connect/cancel footer NEVER clip on small windows or 150% DPI zoom!
			ui.ScrollView().KeepScrollbars(true).Style(s.Grow(1), s.Shrink(1), s.MinHeight(0), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(8), s.Padding(2, 10, 10, 2), s.Width(s.Fill)).Children(func() {

					// Smart Conditional Selector Row: hides redundant single-option `URI Scheme` or `Initial View` columns
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						fam := ConnFamily(d.SelectedCategory.Get())
						driverNames := DriversInFamily(d.Reg, fam)
						if len(driverNames) == 0 {
							for _, m := range d.Reg.List() {
								driverNames = append(driverNames, m.Name)
							}
						}
						drvName := d.SelectedDriver.Get()
						drv, hasDrv := d.Reg.DriverByName(drvName)
						var schemes []string
						if hasDrv {
							schemes = drv.Meta().Schemes
							if len(schemes) > 0 && resolveValidScheme(schemes, d.SelectedScheme.Peek()) != d.SelectedScheme.Peek() {
								d.SelectedScheme.Set(schemes[0])
							}
						}
						caps := d.activeCapabilities()
						allowed := caps.AllowedViewStrings()
						if !caps.SupportsView(ViewMode(d.InitialView.Peek())) {
							d.InitialView.Set(string(caps.DefaultView))
						}
						showScheme := len(schemes) > 1 && drvName != "adb" && drvName != "hdc" && drvName != "k8s" && drvName != "ipmi"
						showInitView := len(allowed) > 1 && drvName != "k8s"

						ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
							ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
								ui.Text(func() string { return app.T("conn.driver") }).
									Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								ui.SelectNamed(d.SelectedDriver, driverNames, DriverHumanLabel).Style(s.Width(s.Fill))
							})
							if showScheme {
								ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
									ui.Text(func() string { return app.T("conn.scheme") }).
										Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									ui.SelectNamed(d.SelectedScheme, schemes, func(sc string) string {
										return sc + "://"
									}).Style(s.Width(s.Fill))
								})
							}
							if showInitView {
								ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
									ui.Text(func() string { return app.T("conn.init_view") }).
										Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									ui.SelectNamed(d.InitialView, allowed, func(v string) string {
										return viewModeDisplayLabelForDriver(app, drvName, ViewMode(v))
									}).Style(s.Width(s.Fill))
								})
							}
						})
					})

					// Capability-Gated Section Switcher (Connection | Framing & CRC | Route & Tunnel)
					ui.Dynamic(func() {
						_ = app.Locale.Get()
						caps := d.activeCapabilities()
						allowRoute := schemeSupportsNetworkRoute(caps.Scheme)
						curSec := d.ActiveSection.Peek()
						if curSec == "framing" && !caps.AllowFraming {
							d.ActiveSection.Set("basic")
						} else if curSec == "proxy" && !allowRoute {
							d.ActiveSection.Set("basic")
						}
						if !caps.AllowFraming && !allowRoute {
							return
						}
						_ = WireGuardState(app).Revision.Get()
						badge := d.ShortRouteBadge()
						ui.Row().Style(
							s.Gap(4),
							s.Padding(3),
							s.Radius(4),
							s.Background(s.Palette.Background),
							s.Width(s.Fill),
						).Children(func() {
							renderDialogTabChip(d.ActiveSection, "basic", func() string { return app.T("conn.tab_basic") })
							if caps.AllowFraming {
								renderDialogTabChip(d.ActiveSection, "framing", func() string { return app.T("conn.tab_framing") })
							}
							if allowRoute {
								renderDialogTabChip(d.ActiveSection, "proxy", func() string {
									if badge != "" {
										return fmt.Sprintf(app.T("route.tab_active_fmt"), badge)
									}
									return app.T("route.tab_title")
								})
							}
						})
					})

					// Pinned above-the-fold Active Tunnel Banner (visible on ALL tabs without scrolling; 1-click Clear Tunnel!)
					RenderPinnedActiveRouteBanner(app, d)

					// Active Tab Form Content
					ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
						ui.Dynamic(func() {
							lang := app.Locale.Get()
							caps := d.activeCapabilities()
							sec := d.ActiveSection.Get()

							switch {
							case sec == "framing" && caps.AllowFraming:
								fSnap := d.SnapshotConfig("framer", d.framerSchema)
								renderSchemaSectionResponsive(d, "framer", d.framerSchema, fSnap, lang)

							case sec == "proxy" && schemeSupportsNetworkRoute(caps.Scheme):
								renderProxyAndTLSSection(app, d)

							default:
								ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
									ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
										ui.Text(func() string { return app.T("conn.display_name") }).
											Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										ui.TextInput(d.SessionTitle).
											Placeholder(app.TP("conn.display_name_ph")).
											Style(s.Width(s.Fill))
									})
									ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
										ui.Text(func() string { return app.T("conn.target_folder") }).
											Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
										RenderConnectionFolderSelector(app, d.TargetFolder)
									})
								})

								drvName := d.SelectedDriver.Get()
								if drvName == "serial" {
									RenderSerialHardwarePickerSection(app, d, lang)
									return
								}
								if drvName == "libvirt" {
									RenderNewConnLibvirtSection(app, d)
									return
								}
								if drvName == "pve" {
									RenderNewConnPVESection(app, d)
									return
								}
								if drvName == "vsphere" {
									RenderNewConnVSphereSection(app, d)
									return
								}
								if drvName == "k8s" {
									RenderNewConnK8sSection(app, d)
									return
								}
								if drvName == "ipmi" {
									RenderNewConnIPMISection(app, d)
									return
								}
								if drvName == "adb" {
									RenderNewConnADBSection(app, d)
									return
								}
								if drvName == "hdc" {
									RenderNewConnHDCSection(app, d)
									return
								}
								if drvName == "s3" {
									RenderNewConnS3PresetHelper(app, d)
								}
								if drvName == "mydesk" {
									RenderNewConnMyDeskDiscoveryHelper(app, d)
								}
								RenderNewConnKeyringBar(app, d, drvName)
								drv, ok := d.Reg.DriverByName(drvName)
								if !ok {
									return
								}
								schema := drv.Schema()
								snap := d.SnapshotConfig(drvName, schema)
								if drvName == "mydesk" {
									if app.ensureMyDeskRelayMgr().NewConnMode.Get() == myDeskModeRelayID {
										renderMyDeskRelayIDFormCompact(d, schema, lang)
									} else {
										renderMyDeskLANDirectFormCompact(d, schema, lang)
									}
								} else {
									renderSchemaSectionResponsive(d, drvName, schema, snap, lang)
								}
							}
						})
					})

					// Live Canonical Session URI Preview Bar
					ui.Dynamic(func() {
						drvName := d.SelectedDriver.Get()
						drv, ok := d.Reg.DriverByName(drvName)
						if !ok {
							return
						}
						schema := drv.Schema()
						snap := d.SnapshotConfig(drvName, schema)
						if krID := strings.TrimSpace(app.KeyringState().ConnBoundKeyringID.Get()); krID != "" && DriverSupportsKeyringCredentials(drvName) {
							snap["keyring_id"] = krID
						}
						if drvName == "mydesk" {
							mgr := app.ensureMyDeskRelayMgr()
							_ = mgr.NewConnMode.Get()
							_ = mgr.SelectedConnectRelayID.Get()
							_ = mgr.Servers.Get()
							normalizeMyDeskDialogSnapshot(app, snap)
						}
						scheme := resolveValidScheme(drv.Meta().Schemes, d.SelectedScheme.Get())
						if drvName == "serial" && d.SerialPicker != nil {
							_ = d.SerialPicker.TargetMode.Get()
							_ = d.SerialPicker.RemoteHost.Get()
							_ = d.SerialPicker.RemotePort.Get()
							_ = d.SerialPicker.RemoteUser.Get()
							_ = d.SerialPicker.UseSudo.Get()
							scheme, _ = app.SyncSerialRemoteConfigIntoSnapshot(d, snap)
						}
						if drvName == "libvirt" {
							aux := app.ensureKVMAux()
							_ = aux.ConnHostMode.Get()
							_ = aux.ConnSavedSSHID.Get()
							_ = aux.ConnSSHHost.Get()
							_ = aux.ConnSSHPort.Get()
							_ = aux.ConnSSHUser.Get()
							_ = aux.ConnVMTarget.Get()
							_ = aux.ConnViewMode.Get()
							_ = aux.ConnAutoStart.Get()
							_ = aux.ConnGuestUser.Get()
							scheme = app.SyncLibvirtNewConnIntoSnapshot(d, snap)
						}
						var pvePreviewURI string
						if drvName == "pve" {
							uiSt := app.ensurePVENewConnUI()
							_ = uiSt.ConnMode.Get()
							_ = uiSt.AuthMode.Get()
							_ = uiSt.SSHSubMode.Get()
							_ = uiSt.Host.Get()
							_ = uiSt.Port.Get()
							_ = uiSt.TokenID.Get()
							_ = uiSt.Username.Get()
							_ = uiSt.SavedSSHID.Get()
							_ = uiSt.SSHHost.Get()
							_ = uiSt.SSHPort.Get()
							_ = uiSt.SSHUser.Get()
							_ = uiSt.Insecure.Get()
							scheme, pvePreviewURI, _ = app.SyncPVENewConnIntoSnapshot(d, snap)
						}
						d.ApplyUnifiedRouteToConfig(scheme, snap, false)
						previewURI := formatConnectionPreviewURI(scheme, snap, &schema)
						if drvName == "pve" && pvePreviewURI != "" {
							previewURI = pvePreviewURI
						}
						if drvName == "vsphere" {
							uiSt := app.ensureVSphereNewConnUI()
							_ = uiSt.Mode.Get()
							_ = uiSt.Host.Get()
							_ = uiSt.Port.Get()
							_ = uiSt.Username.Get()
							_ = uiSt.Datacenter.Get()
							_ = uiSt.Insecure.Get()
							var vsPreview string
							scheme, vsPreview = app.SyncVSphereNewConnIntoSnapshot(d, snap)
							if vsPreview != "" {
								previewURI = vsPreview
							}
						}
						if drvName == "k8s" {
							uiSt := app.ensureK8sNewConnUI()
							_ = uiSt.ConnMode.Get()
							_ = uiSt.Host.Get()
							_ = uiSt.Port.Get()
							_ = uiSt.Token.Get()
							_ = uiSt.KubeconfigPath.Get()
							_ = uiSt.ContextName.Get()
							_ = uiSt.Namespace.Get()
							_ = uiSt.Insecure.Get()
							_ = uiSt.SSHSourceMode.Get()
							_ = uiSt.SavedSSHID.Get()
							_ = uiSt.SSHHost.Get()
							_ = uiSt.SSHPort.Get()
							_ = uiSt.SSHUser.Get()
							var k8sPreview string
							scheme, k8sPreview = app.SyncK8sNewConnIntoSnapshot(d, snap)
							if k8sPreview != "" {
								previewURI = k8sPreview
							}
						}
						if drvName == "ipmi" {
							uiSt := app.ensureIPMINewConnUI()
							_ = uiSt.ConnMode.Get()
							_ = uiSt.Host.Get()
							_ = uiSt.RedfishPort.Get()
							_ = uiSt.IPMIPort.Get()
							_ = uiSt.Username.Get()
							_ = uiSt.Password.Get()
							_ = uiSt.Insecure.Get()
							_ = uiSt.SSHSourceMode.Get()
							_ = uiSt.SavedSSHID.Get()
							_ = uiSt.SSHHost.Get()
							_ = uiSt.SSHPort.Get()
							_ = uiSt.SSHUser.Get()
							var ipmiPreview string
							scheme, ipmiPreview = app.SyncIPMINewConnIntoSnapshot(d, snap)
							if ipmiPreview != "" {
								previewURI = ipmiPreview
							}
						}
						if drvName == "adb" {
							uiSt := app.ensureADBNewConnUI()
							_ = uiSt.TransportMode.Get()
							_ = uiSt.DaemonAddr.Get()
							_ = uiSt.SelectedSerial.Get()
							_ = uiSt.DirectHost.Get()
							_ = uiSt.DirectPort.Get()
							_ = uiSt.DirectUseTLS.Get()
							_ = uiSt.SSHSourceMode.Get()
							_ = uiSt.SavedSSHID.Get()
							_ = uiSt.SSHHost.Get()
							_ = uiSt.SSHPort.Get()
							_ = uiSt.SSHUser.Get()
							_ = uiSt.InitialDir.Get()
							_ = uiSt.PrivMode.Get()
							_ = uiSt.RunAsPkg.Get()
							_ = uiSt.ScreenFPS.Get()
							var adbPreview string
							scheme, adbPreview = app.SyncADBNewConnIntoSnapshot(d, snap)
							if adbPreview != "" {
								previewURI = adbPreview
							}
						}
						if drvName == "hdc" {
							uiSt := app.ensureHDCNewConnUI()
							_ = uiSt.TransportMode.Get()
							_ = uiSt.ServerAddr.Get()
							_ = uiSt.SelectedKey.Get()
							_ = uiSt.DirectHost.Get()
							_ = uiSt.DirectPort.Get()
							_ = uiSt.SSHSourceMode.Get()
							_ = uiSt.SavedSSHID.Get()
							_ = uiSt.SSHHost.Get()
							_ = uiSt.SSHPort.Get()
							_ = uiSt.SSHUser.Get()
							_ = uiSt.InitialDir.Get()
							_ = uiSt.PrivMode.Get()
							_ = uiSt.ScreenFPS.Get()
							var hdcPreview string
							scheme, hdcPreview = app.SyncHDCNewConnIntoSnapshot(d, snap)
							if hdcPreview != "" {
								previewURI = hdcPreview
							}
						}

						ui.Column().Style(
							s.Padding(7, 12),
							s.Radius(4),
							s.Background(s.Palette.Background),
							s.BorderWidth(1),
							s.BorderColor(s.Palette.Border),
							s.Gap(2),
							s.Width(s.Fill),
						).Children(func() {
							ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
								ui.Text(func() string { return app.T("conn.uri_preview") }).
									Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
								SecondaryButtonSM(app.T("conn.copy_uri"), func() {
									app.CopyTextToClipboard(previewURI)
									app.StatusBanner.Set(app.TP("conn.copied_uri"))
								})
							})
							ui.Text(previewURI).
								Style(s.Font("monospace"), s.FontSize(11.5), s.TextColor(s.Palette.Accent), s.SingleLine(true))
						})
					})
				})
			})

			ui.Show(func() bool { return d.ValidationErr.Get() != "" }, func() {
				ui.Text(d.ValidationErr).Style(s.FontSize(12), s.TextColor(s.Palette.Danger))
			})

			ui.Divider()

			// Spacious Non-Colliding Footer (supports both Create Mode and In-Place Edit Mode!)
			ui.Dynamic(func() {
				isEdit := d.EditingBookmarkID.Get() != ""
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(16), s.Width(s.Fill)).Children(func() {
					if isEdit {
						ui.Spacer()
					} else {
						ui.Checkbox(d.SaveBookmark, app.T("conn.save_vault"))
					}

					ui.Row().Style(s.Gap(8), s.Shrink(0)).Children(func() {
						ui.Button(app.T("conn.cancel")).OnClick(func() {
							d.ValidationErr.Set("")
							d.EditingBookmarkID.Set("")
							app.NewConnOpen.Set(false)
						})
						if isEdit {
							ui.Button(app.T("conn.save_only")).OnClick(func() {
								submitConnectionDialog(app, d, false)
							})
							ui.PrimaryButton(app.T("conn.save_and_connect")).OnClick(func() {
								submitConnectionDialog(app, d, true)
							})
						} else {
							ui.PrimaryButton(app.T("conn.connect")).OnClick(func() {
								submitNewConnection(app, d)
							})
						}
					})
				})
			})
		})
	})
}

func renderProxyAndTLSSection(app *AppState, d *NewConnDialogState) {
	ui.Column().Style(s.Gap(10), s.Width(s.Fill)).Children(func() {
		RenderUnifiedNetworkRouteCard(app, d)
		RenderAdvancedPreConnectCard(app, d)
	})
}

// formatConnectionPreviewURI formats a clean, directly round-trippable canonical URI for the preview bar
// (displaying `mydesk://804-612-937?relay=...` instead of `mydesk://lan:21119?device_id=804-612-937...` in Relay mode).
func formatConnectionPreviewURI(scheme string, snap protocol.ConfigMap, schema *protocol.ConfigSchema) string {
	if strings.EqualFold(scheme, "mydesk") {
		devID := strings.TrimSpace(snap.String("device_id"))
		host := strings.TrimSpace(snap.String("host"))
		if devID != "" && (host == "" || strings.EqualFold(host, "lan")) {
			previewCfg := make(protocol.ConfigMap, len(snap))
			for k, v := range snap {
				previewCfg[k] = v
			}
			previewCfg["host"] = mydesk.FormatCanonicalDeviceID(devID)
			delete(previewCfg, "port")
			delete(previewCfg, "device_id")
			return protocol.FormatURI(scheme, previewCfg, false, schema)
		}
	}
	return protocol.FormatURI(scheme, snap, false, schema)
}

// renderMyDeskRelayIDFormCompact renders the MyDesk Relay + Device-ID fields in a tight 2-column grid
// (`device_id | password`, `max_fps | quality_mode`, `resolution | transport`, `view_only`) without
// redundant section headers so 100% of `New Connection -> MyDesk` fits above the fold with zero scrolling.
func renderMyDeskRelayIDFormCompact(d *NewConnDialogState, schema protocol.ConfigSchema, lang string) {
	byKey := make(map[string]protocol.FieldSpec, len(schema.Fields))
	for _, f := range schema.Fields {
		byKey[f.Key] = f
	}
	renderPair := func(k1, k2 string) {
		f1, ok1 := byKey[k1]
		f2, ok2 := byKey[k2]
		if ok1 && ok2 {
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				renderScalarOrSelectCell(d, "mydesk", f1, lang, true)
				renderScalarOrSelectCell(d, "mydesk", f2, lang, true)
			})
		} else if ok1 {
			renderScalarOrSelectCell(d, "mydesk", f1, lang, false)
		} else if ok2 {
			renderScalarOrSelectCell(d, "mydesk", f2, lang, false)
		}
	}
	ui.Column().Style(s.Gap(7), s.Width(s.Fill)).Children(func() {
		renderPair("device_id", "password")
		renderPair("max_fps", "quality_mode")
		renderPair("resolution", "transport")
		if fViewOnly, ok := byKey["view_only"]; ok {
			renderBoolFieldRow(d, "mydesk", fViewOnly, lang)
		}
	})
}

func renderSchemaSectionResponsive(
	d *NewConnDialogState,
	ns string,
	schema protocol.ConfigSchema,
	snap protocol.ConfigMap,
	lang string,
) {
	var visible []protocol.FieldSpec
	for _, field := range schema.Fields {
		if isHiddenRouteSchemaKey(field.Key) {
			continue
		}
		if field.VisibleWhen.Evaluate(snap) {
			visible = append(visible, field)
		}
	}

	ui.Column().Style(s.Gap(5), s.Width(s.Fill)).Children(func() {
		ui.Text(TranslateSchemaLabel(lang, schema.Title)).
			Style(s.FontSize(12.5), s.FontWeight(s.Semibold))

		lastGroup := ""
		i := 0
		for i < len(visible) {
			f1 := visible[i]
			if f1.Group != "" && f1.Group != lastGroup {
				lastGroup = f1.Group
				ui.Text(TranslateSchemaLabel(lang, f1.Group)).Style(
					s.FontSize(10.5),
					s.FontWeight(s.Bold),
					s.TextColor(s.Palette.Accent),
					s.Padding(2, 0, 0, 0),
				)
			}
			if f1.Type == protocol.FieldBool {
				renderBoolFieldRow(d, ns, f1, lang)
				i++
				continue
			}
			if f1.Type == protocol.FieldFilePath {
				renderScalarOrSelectCell(d, ns, f1, lang, false)
				i++
				continue
			}
			if i+1 < len(visible) &&
				visible[i+1].Type != protocol.FieldBool &&
				visible[i+1].Type != protocol.FieldFilePath &&
				(visible[i+1].Group == "" || visible[i+1].Group == f1.Group) {
				f2 := visible[i+1]
				ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
					renderScalarOrSelectCell(d, ns, f1, lang, true)
					renderScalarOrSelectCell(d, ns, f2, lang, true)
				})
				i += 2
				continue
			}
			renderScalarOrSelectCell(d, ns, f1, lang, false)
			i++
		}
	})
}

func formatFieldLabel(f protocol.FieldSpec, lang string) string {
	lbl := TranslateSchemaLabel(lang, f.Label)
	if f.Required {
		lbl += " *"
	}
	return lbl
}

func renderBoolFieldRow(d *NewConnDialogState, ns string, f protocol.FieldSpec, lang string) {
	label := formatFieldLabel(f, lang)
	ui.Row().Style(
		s.Justify(s.SpaceBetween),
		s.Align(s.Center),
		s.Width(s.Fill),
		s.Padding(5, 10),
		s.Radius(4),
		s.Background(s.Palette.Background),
	).Children(func() {
		ui.Text(label).Style(s.FontSize(12))
		ui.Switch(d.boolSig(ns, f.Key), "").Label(f.Label)
	})
}

func renderScalarOrSelectCell(d *NewConnDialogState, ns string, f protocol.FieldSpec, lang string, inRow bool) {
	label := formatFieldLabel(f, lang)
	col := ui.Column().Style(s.Gap(4))
	if inRow {
		col.Style(s.Grow(1), s.Basis(0), s.MinWidth(0))
	} else {
		col.Style(s.Width(s.Fill))
	}
	col.Children(func() {
		if f.Type == protocol.FieldFilePath && d.App != nil && ns == "ssh" && f.Key == "key_path" {
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
				ui.Text(label).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
				SecondaryButtonSM(d.App.T("conn.manage_keys_btn"), func() {
					d.App.OpenSSHKeyManager()
				})
			})
		} else {
			ui.Text(label).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		}
		if f.Type == protocol.FieldFilePath && d.App != nil {
			exts, quick := DiscoverQuickFilesForField(ns, f.Key)
			RenderFileDropAndBrowseField(d.App, d.strSig(ns, f.Key), PickerOpenFile, "", exts, quick, nil)
			return
		}
		if f.Type == protocol.FieldSelect {
			opts := make([]string, 0, len(f.Options))
			labelByVal := make(map[string]string, len(f.Options))
			for _, o := range f.Options {
				opts = append(opts, o.Value)
				if o.Label != "" {
					labelByVal[o.Value] = o.Label
				} else {
					labelByVal[o.Value] = o.Value
				}
			}
			ui.SelectNamed(d.strSig(ns, f.Key), opts, func(val string) string {
				if lbl, ok := labelByVal[val]; ok {
					return TranslateSchemaLabel(lang, lbl)
				}
				return val
			}).Style(s.Width(s.Fill))
			return
		}
		sig := d.strSig(ns, f.Key)
		if f.Type == protocol.FieldSecret {
			ph := f.Placeholder
			if ph == "" {
				ph = f.Description
			}
			var submitFn func()
			if d.App != nil {
				submitFn = func() {
					submitConnectionDialog(d.App, d, true)
				}
			}
			PasswordInputWithEye(d.App, sig, PasswordInputOptions{
				Placeholder: ph,
				Height:      28,
				OnSubmit:    submitFn,
				OuterStyle:  []s.Attr{s.Width(s.Fill), s.MinWidth(0)},
			})
			return
		}
		inp := ui.TextInput(sig)
		if f.Placeholder != "" {
			inp.Placeholder(f.Placeholder)
		} else if f.Description != "" {
			inp.Placeholder(f.Description)
		}
		if f.Type == protocol.FieldInt || f.Type == protocol.FieldFloat {
			inp.Keyboard(ui.KeyboardNumber)
		}
		if f.Key == "host" {
			inp.OnPaste(func(pasted string) bool {
				clean := strings.TrimSpace(pasted)
				if strings.ContainsAny(clean, " @/") || strings.Count(clean, ":") == 1 || strings.HasPrefix(clean, "[") {
					if ApplySmartConnectionToDraft(d, clean) {
						return true
					}
				}
				return false
			})
		}
		if d.App != nil {
			inp.OnSubmit(func() {
				submitConnectionDialog(d.App, d, true)
			})
		}
		inp.Style(s.Width(s.Fill), s.MinWidth(0))
	})
}

func labeledFlexControl(labelFn func() string, controlFn func()) {
	ui.Column().Style(s.Gap(4), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
		ui.Text(labelFn).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
		controlFn()
	})
}

func resolveValidScheme(schemes []string, current string) string {
	for _, sc := range schemes {
		if sc == current {
			return current
		}
	}
	if len(schemes) > 0 {
		return schemes[0]
	}
	return current
}

func submitNewConnection(app *AppState, d *NewConnDialogState) {
	submitConnectionDialog(app, d, true)
}

func submitConnectionDialog(app *AppState, d *NewConnDialogState, connectNow bool) {
	drvName := d.SelectedDriver.Peek()
	drv, ok := d.Reg.DriverByName(drvName)
	if !ok {
		d.ValidationErr.Set("Unknown protocol driver: " + drvName)
		return
	}

	schema := drv.Schema()
	rawCfg := d.SnapshotConfig(drvName, schema)
	scheme := resolveValidScheme(drv.Meta().Schemes, d.SelectedScheme.Peek())
	var boundSerialSSH *protocol.SSHSession
	if drvName == "serial" && d.SerialPicker != nil {
		scheme, boundSerialSSH = app.SyncSerialRemoteConfigIntoSnapshot(d, rawCfg)
		if scheme == "serial-ssh" && strings.TrimSpace(rawCfg.String("host")) == "" && boundSerialSSH == nil {
			d.ValidationErr.Set("Please specify a remote SSH host for remote serial port connection")
			return
		}
	}
	var pveCanonicalURI string
	var pveBoundSSHTab *TabSession
	var vsphereCanonicalURI string
	var ipmiCanonicalURI string
	if drvName == "ipmi" {
		uiSt := app.ensureIPMINewConnUI()
		m := uiSt.ConnMode.Peek()
		scheme, ipmiCanonicalURI = app.SyncIPMINewConnIntoSnapshot(d, rawCfg)
		if strings.TrimSpace(uiSt.Host.Peek()) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("ipmi.err_host_required"))
			return
		}
		if m == "ssh" {
			if uiSt.SSHSourceMode.Peek() == "saved" && strings.TrimSpace(uiSt.SavedSSHID.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("ipmi.err_ssh_required"))
				return
			}
			if uiSt.SSHSourceMode.Peek() == "custom" && strings.TrimSpace(uiSt.SSHHost.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("ipmi.err_ssh_required"))
				return
			}
		}
	}
	var k8sCanonicalURI string
	if drvName == "k8s" {
		uiSt := app.ensureK8sNewConnUI()
		m := uiSt.ConnMode.Peek()
		scheme, k8sCanonicalURI = app.SyncK8sNewConnIntoSnapshot(d, rawCfg)
		if m == "token" && strings.TrimSpace(uiSt.Host.Peek()) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("k8s.err_target_required"))
			return
		}
		if m == "kubeconfig" && strings.TrimSpace(uiSt.KubeconfigPath.Peek()) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("k8s.err_target_required"))
			return
		}
		if m == "ssh" {
			if uiSt.SSHSourceMode.Peek() == "saved" && strings.TrimSpace(uiSt.SavedSSHID.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("k8s.err_ssh_required"))
				return
			}
			if uiSt.SSHSourceMode.Peek() == "custom" && strings.TrimSpace(uiSt.SSHHost.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("k8s.err_ssh_required"))
				return
			}
		}
	}
	var adbCanonicalURI string
	var hdcCanonicalURI string
	if drvName == "hdc" {
		uiSt := app.ensureHDCNewConnUI()
		tMode := uiSt.TransportMode.Peek()
		scheme, hdcCanonicalURI = app.SyncHDCNewConnIntoSnapshot(d, rawCfg)
		if tMode == "direct" && strings.TrimSpace(uiSt.DirectHost.Peek()) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("hdc.err_host_required"))
			return
		}
		if tMode == "ssh" {
			if uiSt.SSHSourceMode.Peek() == "saved" && strings.TrimSpace(uiSt.SavedSSHID.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("hdc.err_ssh_required"))
				return
			}
			if uiSt.SSHSourceMode.Peek() == "custom" && strings.TrimSpace(uiSt.SSHHost.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("hdc.err_ssh_required"))
				return
			}
		}
	}
	if drvName == "adb" {
		uiSt := app.ensureADBNewConnUI()
		tMode := uiSt.TransportMode.Peek()
		scheme, adbCanonicalURI = app.SyncADBNewConnIntoSnapshot(d, rawCfg)
		if tMode == "direct" && strings.TrimSpace(uiSt.DirectHost.Peek()) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("adb.err_host_required"))
			return
		}
		if tMode == "ssh" {
			if uiSt.SSHSourceMode.Peek() == "saved" && strings.TrimSpace(uiSt.SavedSSHID.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("adb.err_ssh_required"))
				return
			}
			if uiSt.SSHSourceMode.Peek() == "custom" && strings.TrimSpace(uiSt.SSHHost.Peek()) == "" {
				d.ActiveSection.Set("basic")
				d.ValidationErr.Set(app.TP("adb.err_ssh_required"))
				return
			}
		}
	}
	if drvName == "vsphere" {
		scheme, vsphereCanonicalURI = app.SyncVSphereNewConnIntoSnapshot(d, rawCfg)
		if strings.TrimSpace(rawCfg.String("host")) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("conn.err_vsphere_host_required"))
			return
		}
	}
	if drvName == "pve" {
		scheme, pveCanonicalURI, pveBoundSSHTab = app.SyncPVENewConnIntoSnapshot(d, rawCfg)
		if pveCanonicalURI == "" && pveBoundSSHTab == nil {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("conn.err_pve_host_required"))
			return
		}
	}
	if drvName == "libvirt" {
		scheme = app.SyncLibvirtNewConnIntoSnapshot(d, rawCfg)
		if scheme == "libvirt+ssh" && strings.TrimSpace(rawCfg.String("host")) == "" && strings.TrimSpace(rawCfg.String("ssh_bookmark")) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("conn.err_kvm_host_required"))
			return
		}
	}
	if drvName == "mydesk" {
		normalizeMyDeskDialogSnapshot(app, rawCfg)
		if strings.TrimSpace(rawCfg.String("host")) == "" && strings.TrimSpace(rawCfg.String("device_id")) == "" {
			d.ActiveSection.Set("basic")
			d.ValidationErr.Set(app.TP("conn.mydesk_need_target"))
			return
		}
	}
	caps := CapabilitiesForDriver(drvName, scheme)

	normCfg, err := schema.ValidateAndNormalize(rawCfg)
	if err != nil {
		d.ActiveSection.Set("basic")
		d.ValidationErr.Set(humanizeConnSchemaError(app, err))
		return
	}

	var framerRaw protocol.ConfigMap
	if caps.AllowFraming {
		framerRaw = d.SnapshotConfig("framer", d.framerSchema)
		if _, err := framer.BuildFromConfig(framerRaw); err != nil {
			d.ActiveSection.Set("framing")
			d.ValidationErr.Set(err.Error())
			return
		}
	}

	var mws []protocol.TransportMiddleware
	pMode := d.ProxyMode.Peek()
	if !strings.EqualFold(scheme, "serial") && !strings.EqualFold(scheme, "serial-ssh") {
		if pMode == "socks5" {
			addr := strings.TrimSpace(d.SOCKS5Addr.Peek())
			var auth *protocol.SOCKS5Auth
			if u := strings.TrimSpace(d.SOCKS5User.Peek()); u != "" {
				auth = &protocol.SOCKS5Auth{Username: u, Password: d.SOCKS5Pass.Peek()}
			}
			mws = append(mws, protocol.SOCKS5Middleware(addr, auth))
		} else if strings.HasPrefix(pMode, "ssh-tab:") {
			mws = append(mws, resolveJumpMiddlewares(app, pMode)...)
		}
		if d.WrapTLS.Peek() {
			mws = append(mws, protocol.TLSMiddleware(&tls.Config{
				InsecureSkipVerify: d.TLSSkipVerify.Peek(),
				MinVersion:         tls.VersionTLS12,
			}))
		}
	}

	if krID := strings.TrimSpace(app.KeyringState().ConnBoundKeyringID.Peek()); krID != "" && DriverSupportsKeyringCredentials(drvName) {
		normCfg["keyring_id"] = krID
		delete(normCfg, "password")
		delete(normCfg, "passphrase")
		delete(normCfg, "private_key_pem")
		delete(normCfg, "secret_access_key")
	}
	d.ApplyUnifiedRouteToConfig(scheme, normCfg, true)
	uri := protocol.FormatURI(scheme, normCfg, true, &schema)
	if drvName == "pve" && pveCanonicalURI != "" {
		uri = pveCanonicalURI
	}
	if drvName == "vsphere" && vsphereCanonicalURI != "" {
		uri = vsphereCanonicalURI
	}
	if drvName == "k8s" && k8sCanonicalURI != "" {
		uri = k8sCanonicalURI
	}
	if drvName == "ipmi" && ipmiCanonicalURI != "" {
		uri = ipmiCanonicalURI
	}
	if drvName == "adb" && adbCanonicalURI != "" {
		uri = adbCanonicalURI
	}
	if drvName == "hdc" && hdcCanonicalURI != "" {
		uri = hdcCanonicalURI
	}
	title := strings.TrimSpace(d.SessionTitle.Peek())
	editIDPreview := strings.TrimSpace(d.EditingBookmarkID.Peek())
	if editIDPreview == "" && title != "" {
		if krID := strings.TrimSpace(app.KeyringState().ConnBoundKeyringID.Peek()); krID != "" {
			if e, ok := app.KeyringState().Mgr.Lookup(krID); ok && strings.TrimSpace(e.Title) == title {
				if derived := DeriveDefaultConnectionTitle(scheme, normCfg, uri); derived != "" {
					title = derived
				}
			}
		}
	}
	if title == "" {
		title = DeriveDefaultConnectionTitle(scheme, normCfg, uri)
	}
	mode := caps.SanitizeView(ViewMode(d.InitialView.Peek()))
	_ = FamilyForDriver(drvName)
	badgeHex := ProtocolAccentHexForURI(uri)

	editID := strings.TrimSpace(d.EditingBookmarkID.Peek())
	if editID != "" {
		targetFold := NormalizeFolderPath(d.TargetFolder.Peek())
		if targetFold != "" {
			app.CreateBookmarkFolder(targetFold)
		}
		cur := app.Bookmarks.Peek()
		next := make([]Bookmark, len(cur))
		var oldURI, oldName string
		found := false
		for i, existing := range cur {
			if existing.ID == editID {
				oldURI = existing.URI
				oldName = existing.Name
				existing.Name = title
				existing.Folder = targetFold
				existing.Group = drv.Meta().Category
				existing.URI = uri
				existing.BadgeHex = badgeHex
				existing.DefaultMode = mode
				existing.FramerCfg = framerRaw
				found = true
			}
			next[i] = existing
		}
		if found {
			app.Bookmarks.Set(next)
			for _, tab := range app.Tabs.Peek() {
				if tab.RawURI == oldURI && tab.Title.Peek() == oldName {
					tab.Title.Set(title)
				}
			}
			_ = app.SaveVault()
			app.StatusBanner.Set(fmt.Sprintf(app.TP("conn.saved_banner_fmt"), title))
		}
	} else if d.SaveBookmark.Peek() {
		targetFold := NormalizeFolderPath(d.TargetFolder.Peek())
		if targetFold != "" {
			app.CreateBookmarkFolder(targetFold)
		}
		cur := app.Bookmarks.Peek()
		bm := Bookmark{
			ID:          fmt.Sprintf("bm-custom-%d-%d", len(cur)+1, app.tabSeq.Add(1)),
			Name:        title,
			Folder:      targetFold,
			Group:       drv.Meta().Category,
			URI:         uri,
			BadgeHex:    badgeHex,
			DefaultMode: mode,
			FramerCfg:   framerRaw,
		}
		next := make([]Bookmark, len(cur)+1)
		copy(next, cur)
		next[len(cur)] = bm
		app.Bookmarks.Set(next)
		_ = app.SaveVault()
	}

	if d.App != nil {
		d.App.resetPVENewConnUI()
		d.App.resetVSphereNewConnUI()
		d.App.resetK8sNewConnUI()
		d.App.resetIPMINewConnUI()
		d.App.resetADBNewConnUI()
		d.App.resetHDCNewConnUI()
	}
	d.ValidationErr.Set("")
	d.EditingBookmarkID.Set("")
	app.NewConnOpen.Set(false)
	if !connectNow {
		return
	}

	if drvName == "pve" {
		app.OpenPVEWorkbenchTab(uri, pveBoundSSHTab)
		return
	}
	if drvName == "vsphere" {
		app.OpenVSphereWorkbenchTab(uri)
		return
	}
	if drvName == "k8s" && !k8sproto.IsPodSessionURI(uri) {
		app.OpenK8sWorkbenchTab(uri)
		return
	}
	if drvName == "ipmi" && !ipmi.IsDirectSOLURI(uri) {
		app.OpenBMCWorkbenchTab(uri)
		return
	}
	app.OpenProtocolSessionWithBoundSSHAsync(title, uri, badgeHex, mode, framerRaw, mws, boundSerialSSH)
}

func normalizeMyDeskDialogSnapshot(app *AppState, cfg protocol.ConfigMap) {
	if cfg == nil {
		return
	}
	host := strings.TrimSpace(cfg.String("host"))
	devID := strings.TrimSpace(cfg.String("device_id"))
	pw := strings.TrimSpace(cfg.String("password"))

	// Support pasting combined "842-195-637 / Password" into either Host or Device ID
	if strings.Contains(host, " / ") {
		parts := strings.SplitN(host, " / ", 2)
		host = strings.TrimSpace(parts[0])
		if pw == "" {
			pw = strings.TrimSpace(parts[1])
			cfg["password"] = pw
		}
		cfg["host"] = host
	}
	if strings.Contains(devID, " / ") {
		parts := strings.SplitN(devID, " / ", 2)
		devID = strings.TrimSpace(parts[0])
		if pw == "" {
			pw = strings.TrimSpace(parts[1])
			cfg["password"] = pw
		}
		cfg["device_id"] = devID
	}

	// Support host:port entered directly into host
	if host != "" && !strings.HasPrefix(host, "[") {
		if hOnly, pStr, sErr := net.SplitHostPort(host); sErr == nil && hOnly != "" && pStr != "" {
			if pNum, pErr := strconv.Atoi(pStr); pErr == nil && pNum > 0 && pNum <= 65535 {
				host = hOnly
				cfg["host"] = host
				cfg["port"] = pNum
			}
		}
	}

	// If a 9-digit Device ID was typed into Host while Device ID is blank, promote it to device_id
	if devID == "" && mydesk.IsNineDigitDeviceID(host) {
		devID = mydesk.FormatCanonicalDeviceID(host)
		host = ""
		cfg["device_id"] = devID
		cfg["host"] = ""
	} else if devID != "" && mydesk.IsNineDigitDeviceID(devID) {
		devID = mydesk.FormatCanonicalDeviceID(devID)
		cfg["device_id"] = devID
	}

	// In Relay Device-ID mode, always bind the selected saved Relay Server when connecting by Device ID
	if app != nil && app.MyDeskUI != nil {
		mgr := app.ensureMyDeskRelayMgr()
		if mgr.NewConnMode.Peek() == myDeskModeRelayID && devID != "" {
			host = ""
			cfg["host"] = "lan"
			if srv, ok := app.ResolveMyDeskRelayByIDOrDefault(mgr.SelectedConnectRelayID.Peek()); ok {
				cfg["relay"] = srv.Addr
				if srv.Token != "" {
					cfg["relay_token"] = srv.Token
				} else {
					delete(cfg, "relay_token")
				}
			}
		}
	}

	// Allow Device-ID-only connection without typing an IP address
	if host == "" && devID != "" {
		cfg["host"] = "lan"
		if strings.TrimSpace(cfg.String("relay")) == "" && app != nil && app.MyDeskUI != nil {
			if srv, ok := app.ResolveMyDeskRelayByIDOrDefault(app.ensureMyDeskRelayMgr().SelectedConnectRelayID.Peek()); ok {
				cfg["relay"] = srv.Addr
				if strings.TrimSpace(cfg.String("relay_token")) == "" && srv.Token != "" {
					cfg["relay_token"] = srv.Token
				}
			} else if fallbackRelay := mydesk.NormalizeRelayAddr(app.MyDeskUI.RelayAddr.Peek()); fallbackRelay != "" {
				cfg["relay"] = fallbackRelay
				if strings.TrimSpace(cfg.String("relay_token")) == "" {
					if tok := strings.TrimSpace(app.MyDeskUI.RelayToken.Peek()); tok != "" {
						cfg["relay_token"] = tok
					}
				}
			}
		}
	}
	if rawRelay := strings.TrimSpace(cfg.String("relay")); rawRelay != "" {
		cfg["relay"] = mydesk.NormalizeRelayAddr(rawRelay)
	}
}

// DeriveDefaultConnectionTitle returns a clean, protocol-appropriate default display name
// when the user leaves the session title blank (or when a keyring title leaked into a new draft).
func DeriveDefaultConnectionTitle(scheme string, cfg map[string]any, rawURI string) string {
	sch := strings.ToLower(strings.TrimSpace(scheme))
	cfgStr := func(key string) string {
		if cfg == nil {
			return ""
		}
		v, ok := cfg[key]
		if !ok || v == nil {
			return ""
		}
		return strings.TrimSpace(fmt.Sprint(v))
	}

	host := cfgStr("host")
	path := cfgStr("path")

	switch sch {
	case "ssh", "telnet", "rdp", "vnc", "sftp", "ftp", "ftps", "webdav", "webdavs", "http", "https", "tcp", "udp", "rsync", "rsync+ssh":
		if host != "" {
			return host
		}
	case "serial", "serial-ssh":
		if path != "" {
			if idx := strings.LastIndexAny(path, "/\\"); idx >= 0 && idx+1 < len(path) {
				return path[idx+1:]
			}
			return path
		}
		if host != "" {
			return host
		}
	case "mydesk":
		if host != "" && !strings.EqualFold(host, "lan") {
			return host
		}
		if devID := cfgStr("device_id"); devID != "" {
			digits := mydeskNormalizeDigitsOnly(devID)
			if len(digits) == 9 {
				return digits[0:3] + "-" + digits[3:6] + "-" + digits[6:9]
			}
			return devID
		}
		return "MyDesk"
	case "adb", "adb+tcp", "adb+tls", "adb+ssh":
		if parsedADB, aErr := adb.ParseURI(rawURI); aErr == nil {
			if parsedADB.Serial != "" {
				return "ADB · " + parsedADB.Serial
			}
			if parsedADB.DeviceAddr != "" {
				return "ADB · " + parsedADB.DeviceAddr
			}
			if parsedADB.SSHHost != "" {
				return "ADB · " + parsedADB.SSHHost
			}
		}
		return "Android ADB"
	case "hdc", "hdc+tcp", "hdc+ssh":
		if parsedHDC, hErr := hdc.ParseURI(rawURI); hErr == nil {
			if parsedHDC.ConnectKey != "" {
				return "HDC · " + parsedHDC.ConnectKey
			}
			if parsedHDC.DeviceAddr != "" {
				return "HDC · " + parsedHDC.DeviceAddr
			}
			if parsedHDC.SSHHost != "" {
				return "HDC · " + parsedHDC.SSHHost
			}
		}
		return "OpenHarmony HDC"
	case "ipmi", "redfish", "redfish+ssh":
		if parsedBMC, bErr := ipmi.ParseURI(rawURI); bErr == nil && parsedBMC.Host != "" {
			if parsedBMC.OpenSOL {
				return "SOL · " + parsedBMC.Host
			}
			return "BMC · " + parsedBMC.Host
		}
		return "Server BMC"
	case "k8s", "k8s+ssh":
		if parsedK8s, kErr := k8sproto.ParseURI(rawURI); kErr == nil {
			if parsedK8s.PodName != "" {
				return "Pod · " + parsedK8s.PodName
			}
			if parsedK8s.ContextName != "" {
				return "K8s · " + parsedK8s.ContextName
			}
			if parsedK8s.Host != "" {
				return "K8s · " + parsedK8s.Host
			}
		}
		return "Kubernetes"
	case "vsphere", "esxi":
		if host != "" {
			if scheme == "esxi" {
				return "ESXi · " + host
			}
			return "vSphere · " + host
		}
		return "vSphere"
	case "pve", "proxmox", "pve+ssh", "proxmox+ssh":
		if host != "" {
			return "PVE · " + host
		}
		return "Proxmox VE"
	case "libvirt", "libvirt+ssh":
		if vm := cfgStr("vm"); vm != "" {
			return vm
		}
		if host != "" && !strings.EqualFold(host, "local") {
			return host
		}
		return "localhost"
	case "s3", "s3s":
		if bucket := cfgStr("bucket"); bucket != "" {
			return bucket
		}
		if ep := cfgStr("endpoint"); ep != "" {
			return ep
		}
	}

	if ep := CompactEndpoint(rawURI); ep != "" {
		return ep
	}
	if host != "" {
		return host
	}
	return path
}

// renderMyDeskLANDirectFormCompact renders ONLY Direct IP/Tunnel-relevant MyDesk fields in a clean 2-column grid,
// hiding Public Relay Device-ID / Relay Override / Relay Auth Token clutter when Direct LAN IP mode is active.
func renderMyDeskLANDirectFormCompact(d *NewConnDialogState, schema protocol.ConfigSchema, lang string) {
	byKey := make(map[string]protocol.FieldSpec, len(schema.Fields))
	for _, f := range schema.Fields {
		byKey[f.Key] = f
	}
	renderPair := func(k1, k2 string) {
		f1, ok1 := byKey[k1]
		f2, ok2 := byKey[k2]
		if ok1 && ok2 {
			ui.Row().Style(s.Gap(10), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				renderScalarOrSelectCell(d, "mydesk", f1, lang, true)
				renderScalarOrSelectCell(d, "mydesk", f2, lang, true)
			})
		} else if ok1 {
			renderScalarOrSelectCell(d, "mydesk", f1, lang, false)
		} else if ok2 {
			renderScalarOrSelectCell(d, "mydesk", f2, lang, false)
		}
	}
	ui.Column().Style(s.Gap(8), s.Width(s.Fill)).Children(func() {
		renderPair("host", "port")
		renderPair("password", "transport")
		renderPair("resolution", "quality_mode")
		if f, ok := byKey["max_fps"]; ok {
			renderScalarOrSelectCell(d, "mydesk", f, lang, false)
		}
		if f, ok := byKey["view_only"]; ok {
			renderBoolFieldRow(d, "mydesk", f, lang)
		}
	})
}

func humanizeConnSchemaError(app *AppState, err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	low := strings.ToLower(msg)
	if strings.Contains(low, `missing required field "host"`) {
		return app.TP("conn.err_host_required")
	}
	if strings.Contains(low, `field "port"`) && (strings.Contains(low, "range") || strings.Contains(low, "integer") || strings.Contains(low, "65535") || strings.Contains(low, "invalid")) {
		return app.TP("conn.err_port_invalid")
	}
	return strings.TrimPrefix(msg, "protocol config: ")
}
