/**
 * @file mydesk_relay_mgr_view.go
 * @brief Dedicated Multi-Relay Server Registry & Control Center (standalone Modal Dialog + Toolkit Card)
 *        supporting multiple saved MyDesk Public Relay Servers, 1-click HMAC-SHA256 auth & UDP STUN probing,
 *        MRLY role 0x08 online Device-ID discovery, and 1-click local Host binding & New Connection prefill.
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
	"strings"
	"sync"
	"time"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/mydesk"
	"myterm/pkg/vault"
)

const (
	myDeskModeRelayID   = "relay_id"
	myDeskModeLANDirect = "lan_direct"
	myDeskProbeTimeout  = 4 * time.Second
	defaultLegacyRelay  = "relay-default"
)

// MyDeskRelayMgrState holds reactive state for the multi-relay server registry,
// the dedicated relay manager modal, and the new-connection relay selector.
type MyDeskRelayMgrState struct {
	ModalOpen              *ui.Signal[bool]
	Servers                *ui.Signal[[]vault.StoredMyDeskRelayServer]
	ActiveHostRelayID      *ui.Signal[string]
	SelectedConnectRelayID *ui.Signal[string]
	NewConnMode            *ui.Signal[string]

	EditingID  *ui.Signal[string]
	DraftName  *ui.Signal[string]
	DraftAddr  *ui.Signal[string]
	DraftToken *ui.Signal[string]
	DraftError *ui.Signal[string]

	ProbeBusyID  *ui.Signal[string]
	ProbeResults *ui.Signal[map[string]mydesk.RelayProbeResult]
	ProbeErrors  *ui.Signal[map[string]string]

	probeMu       sync.Mutex
	probeInFlight map[string]bool
	liveLoopStop  chan struct{}
}

// NewMyDeskRelayMgrState constructs clean reactive signals for MyDesk multi-relay management.
func NewMyDeskRelayMgrState() *MyDeskRelayMgrState {
	return &MyDeskRelayMgrState{
		ModalOpen:              ui.NewSignal(false),
		Servers:                ui.NewSignalFunc([]vault.StoredMyDeskRelayServer{}, nil),
		ActiveHostRelayID:      ui.NewSignal(""),
		SelectedConnectRelayID: ui.NewSignal(""),
		NewConnMode:            ui.NewSignal(myDeskModeRelayID),

		EditingID:  ui.NewSignal(""),
		DraftName:  ui.NewSignal(""),
		DraftAddr:  ui.NewSignal(""),
		DraftToken: ui.NewSignal(""),
		DraftError: ui.NewSignal(""),

		ProbeBusyID:  ui.NewSignal(""),
		ProbeResults: ui.NewSignalFunc(map[string]mydesk.RelayProbeResult{}, nil),
		ProbeErrors:  ui.NewSignalFunc(map[string]string{}, nil),
	}
}

func (u *MyDeskUIState) ensureRelayMgr() *MyDeskRelayMgrState {
	if u.RelayMgr == nil {
		u.RelayMgr = NewMyDeskRelayMgrState()
	}
	return u.RelayMgr
}

func (a *AppState) ensureMyDeskRelayMgr() *MyDeskRelayMgrState {
	if a.MyDeskUI == nil {
		a.MyDeskUI = NewMyDeskUIState()
	}
	return a.MyDeskUI.ensureRelayMgr()
}

func cloneStoredRelayServers(in []vault.StoredMyDeskRelayServer) []vault.StoredMyDeskRelayServer {
	if len(in) == 0 {
		return nil
	}
	out := make([]vault.StoredMyDeskRelayServer, len(in))
	copy(out, in)
	return out
}

func generateRelayServerID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("relay-%d", time.Now().UnixNano())
	}
	return "relay-" + hex.EncodeToString(b[:])
}

func defaultRelayDisplayName(normAddr string) string {
	if h, _, err := net.SplitHostPort(normAddr); err == nil && strings.TrimSpace(h) != "" {
		return strings.TrimSpace(h)
	}
	return normAddr
}

func findRelayServerByID(list []vault.StoredMyDeskRelayServer, id string) (vault.StoredMyDeskRelayServer, bool) {
	id = strings.TrimSpace(id)
	if id == "" {
		return vault.StoredMyDeskRelayServer{}, false
	}
	for _, srv := range list {
		if srv.ID == id {
			return srv, true
		}
	}
	return vault.StoredMyDeskRelayServer{}, false
}

func findDefaultRelayServer(list []vault.StoredMyDeskRelayServer) (vault.StoredMyDeskRelayServer, bool) {
	if len(list) == 0 {
		return vault.StoredMyDeskRelayServer{}, false
	}
	for _, srv := range list {
		if srv.IsDefault {
			return srv, true
		}
	}
	return list[0], true
}

// EnsureLegacyRelayMigrated normalizes stored relay server records and migrates a legacy single
// RelayAddr/RelayToken pair into a default entry when RelayServers is empty.
func EnsureLegacyRelayMigrated(cfg *vault.StoredMyDeskConfig) ([]vault.StoredMyDeskRelayServer, string) {
	if cfg == nil {
		return nil, ""
	}
	servers := cloneStoredRelayServers(cfg.RelayServers)
	activeHostID := strings.TrimSpace(cfg.ActiveHostRelayID)

	if len(servers) == 0 && strings.TrimSpace(cfg.RelayAddr) != "" {
		norm := mydesk.NormalizeRelayAddr(cfg.RelayAddr)
		servers = []vault.StoredMyDeskRelayServer{
			{
				ID:        defaultLegacyRelay,
				Name:      defaultRelayDisplayName(norm),
				Addr:      norm,
				Token:     strings.TrimSpace(cfg.RelayToken),
				IsDefault: true,
			},
		}
		if activeHostID == "" {
			activeHostID = defaultLegacyRelay
		}
		return servers, activeHostID
	}

	if len(servers) > 0 {
		hasDefault := false
		for i := range servers {
			servers[i].Addr = mydesk.NormalizeRelayAddr(servers[i].Addr)
			if strings.TrimSpace(servers[i].ID) == "" {
				servers[i].ID = generateRelayServerID()
			}
			if strings.TrimSpace(servers[i].Name) == "" {
				servers[i].Name = defaultRelayDisplayName(servers[i].Addr)
			}
			if servers[i].IsDefault {
				if hasDefault {
					servers[i].IsDefault = false
				} else {
					hasDefault = true
				}
			}
		}
		if !hasDefault {
			servers[0].IsDefault = true
		}
		if activeHostID != "" && activeHostID != "none" {
			if _, ok := findRelayServerByID(servers, activeHostID); !ok {
				if def, dOK := findDefaultRelayServer(servers); dOK {
					activeHostID = def.ID
				}
			}
		}
	}
	return servers, activeHostID
}

// OpenMyDeskRelayManagerModal opens the dedicated Multi-Relay Server Manager modal dialog.
func (a *AppState) OpenMyDeskRelayManagerModal() {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	mgr.DraftError.Set("")
	mgr.ModalOpen.Set(true)
	a.ProbeAllMyDeskRelayServersAsync()
	a.ensureRelayLivenessMonitor()
}

// InvalidateMyDeskRelayProbeByAddr marks any saved relay matching rawAddr as disconnected immediately.
func (a *AppState) InvalidateMyDeskRelayProbeByAddr(rawAddr, reason string) {
	if a == nil {
		return
	}
	norm := mydesk.NormalizeRelayAddr(rawAddr)
	if norm == "" {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	servers := mgr.Servers.Peek()
	errMap := copyProbeErrorsMap(mgr.ProbeErrors.Peek())
	resMap := copyProbeResultsMap(mgr.ProbeResults.Peek())
	changed := false
	msg := strings.TrimSpace(reason)
	if msg == "" {
		msg = a.TP("mydesk.relay_lost_inline")
	}
	for _, sItem := range servers {
		if mydesk.NormalizeRelayAddr(sItem.Addr) == norm {
			delete(resMap, sItem.ID)
			errMap[sItem.ID] = msg
			changed = true
		}
	}
	if changed {
		mgr.ProbeResults.Set(resMap)
		mgr.ProbeErrors.Set(errMap)
	}
}

func (a *AppState) ensureRelayLivenessMonitor() {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	mgr.probeMu.Lock()
	if mgr.liveLoopStop != nil {
		mgr.probeMu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	mgr.liveLoopStop = stopCh
	mgr.probeMu.Unlock()

	a.SafeGo("mydesk-relay-liveness", func(appCtx context.Context) {
		ticker := time.NewTicker(3500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-appCtx.Done():
				return
			case <-ticker.C:
				modalOpen := mgr.ModalOpen.Peek()
				newConnMyDesk := a.NewConnOpen != nil && a.NewConnOpen.Peek() &&
					a.DraftState != nil && a.DraftState.SelectedDriver.Peek() == "mydesk"
				if !modalOpen && !newConnMyDesk {
					mgr.probeMu.Lock()
					if mgr.liveLoopStop == stopCh {
						mgr.liveLoopStop = nil
					}
					mgr.probeMu.Unlock()
					return
				}
				checkDev := ""
				if newConnMyDesk && a.DraftState != nil {
					checkDev = a.DraftState.strSig("mydesk", "device_id").Peek()
				}
				for _, srv := range mgr.Servers.Peek() {
					a.probeMyDeskRelayServerInternal(srv.ID, checkDev, false)
				}
			}
		}
	})
}

// CloseRelayLivenessMonitor stops any active MyDesk relay liveness background ticker cleanly.
func (a *AppState) CloseRelayLivenessMonitor() {
	if a == nil || a.MyDeskUI == nil || a.MyDeskUI.RelayMgr == nil {
		return
	}
	mgr := a.MyDeskUI.RelayMgr
	mgr.probeMu.Lock()
	ch := mgr.liveLoopStop
	mgr.liveLoopStop = nil
	mgr.probeMu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// CloseMyDeskRelayManagerModal closes the dedicated Multi-Relay Server Manager modal dialog.
func (a *AppState) CloseMyDeskRelayManagerModal() {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	mgr.DraftError.Set("")
	mgr.ModalOpen.Set(false)
}

// StartNewMyDeskRelayDraft clears the add/edit form in the Multi-Relay Server Manager.
func (a *AppState) StartNewMyDeskRelayDraft() {
	mgr := a.ensureMyDeskRelayMgr()
	mgr.EditingID.Set("")
	mgr.DraftName.Set("")
	mgr.DraftAddr.Set("")
	mgr.DraftToken.Set("")
	mgr.DraftError.Set("")
}

// StartEditMyDeskRelayServer loads an existing saved Relay Server into the edit form.
func (a *AppState) StartEditMyDeskRelayServer(id string) {
	mgr := a.ensureMyDeskRelayMgr()
	srv, ok := findRelayServerByID(mgr.Servers.Peek(), id)
	if !ok {
		return
	}
	mgr.EditingID.Set(srv.ID)
	mgr.DraftName.Set(srv.Name)
	mgr.DraftAddr.Set(srv.Addr)
	mgr.DraftToken.Set(srv.Token)
	mgr.DraftError.Set("")
}

// ResolveMyDeskRelayByIDOrDefault returns the requested saved Relay Server, falling back to the default entry.
func (a *AppState) ResolveMyDeskRelayByIDOrDefault(id string) (vault.StoredMyDeskRelayServer, bool) {
	if a == nil {
		return vault.StoredMyDeskRelayServer{}, false
	}
	mgr := a.ensureMyDeskRelayMgr()
	list := mgr.Servers.Peek()
	if srv, ok := findRelayServerByID(list, id); ok {
		return srv, true
	}
	return findDefaultRelayServer(list)
}

// SyncSelectedRelayIntoNewConnDraft writes the selected Relay Server's address & token into the MyDesk New Connection draft.
func (a *AppState) SyncSelectedRelayIntoNewConnDraft(d *NewConnDialogState) {
	if a == nil || d == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	srv, ok := a.ResolveMyDeskRelayByIDOrDefault(mgr.SelectedConnectRelayID.Peek())
	if !ok {
		return
	}
	if mgr.SelectedConnectRelayID.Peek() != srv.ID {
		mgr.SelectedConnectRelayID.Set(srv.ID)
	}
	d.strSig("mydesk", "relay").Set(srv.Addr)
	d.strSig("mydesk", "relay_token").Set(srv.Token)
	if mgr.NewConnMode.Peek() == myDeskModeRelayID {
		d.strSig("mydesk", "host").Set("")
	}
}

// AddOrSaveMyDeskRelayServer adds or updates a Relay Server entry, saves Vault, syncs draft/host state, and runs an async probe.
func (a *AppState) AddOrSaveMyDeskRelayServer(name, addr, token string) (vault.StoredMyDeskRelayServer, error) {
	if a == nil {
		return vault.StoredMyDeskRelayServer{}, errors.New("nil app state")
	}
	mgr := a.ensureMyDeskRelayMgr()
	normAddr := mydesk.NormalizeRelayAddr(addr)
	if normAddr == "" {
		err := errors.New(a.TP("mydesk.relay.err_empty_addr"))
		mgr.DraftError.Set(err.Error())
		return vault.StoredMyDeskRelayServer{}, err
	}
	dispName := strings.TrimSpace(name)
	if dispName == "" {
		dispName = defaultRelayDisplayName(normAddr)
	}
	cleanTok := strings.TrimSpace(token)

	list := cloneStoredRelayServers(mgr.Servers.Peek())
	editID := strings.TrimSpace(mgr.EditingID.Peek())
	var saved vault.StoredMyDeskRelayServer
	updated := false

	if editID != "" {
		for i := range list {
			if list[i].ID == editID {
				list[i].Name = dispName
				list[i].Addr = normAddr
				list[i].Token = cleanTok
				saved = list[i]
				updated = true
				break
			}
		}
	}
	if !updated {
		for i := range list {
			if strings.EqualFold(list[i].Addr, normAddr) && editID == "" {
				list[i].Name = dispName
				list[i].Token = cleanTok
				saved = list[i]
				updated = true
				break
			}
		}
	}
	if !updated {
		saved = vault.StoredMyDeskRelayServer{
			ID:        generateRelayServerID(),
			Name:      dispName,
			Addr:      normAddr,
			Token:     cleanTok,
			IsDefault: len(list) == 0,
		}
		list = append(list, saved)
	}

	mgr.Servers.Set(list)
	a.StartNewMyDeskRelayDraft()

	mgr.SelectedConnectRelayID.Set(saved.ID)
	curHostID := strings.TrimSpace(mgr.ActiveHostRelayID.Peek())
	if curHostID == "" || curHostID == saved.ID || (len(list) == 1 && curHostID != "none") {
		mgr.ActiveHostRelayID.Set(saved.ID)
		a.MyDeskUI.RelayAddr.Set(saved.Addr)
		a.MyDeskUI.RelayToken.Set(saved.Token)
		a.ApplyMyDeskRelayConfigLive()
	}

	if a.DraftState != nil && a.DraftState.SelectedDriver.Peek() == "mydesk" {
		a.SyncSelectedRelayIntoNewConnDraft(a.DraftState)
	}

	_ = a.SaveVault()
	a.ProbeMyDeskRelayServerAsync(saved.ID, "")
	return saved, nil
}

// DeleteMyDeskRelayServer removes a saved Relay Server by ID and updates default/host selections cleanly.
func (a *AppState) DeleteMyDeskRelayServer(id string) {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	cur := mgr.Servers.Peek()
	next := make([]vault.StoredMyDeskRelayServer, 0, len(cur))
	removedDefault := false
	for _, srv := range cur {
		if srv.ID == id {
			if srv.IsDefault {
				removedDefault = true
			}
			continue
		}
		next = append(next, srv)
	}
	if removedDefault && len(next) > 0 {
		next[0].IsDefault = true
	}
	mgr.Servers.Set(next)
	if mgr.EditingID.Peek() == id {
		a.StartNewMyDeskRelayDraft()
	}

	if len(next) == 0 {
		mgr.ActiveHostRelayID.Set("")
		mgr.SelectedConnectRelayID.Set("")
		a.MyDeskUI.RelayAddr.Set("")
		a.MyDeskUI.RelayToken.Set("")
		a.ApplyMyDeskRelayConfigLive()
	} else {
		defSrv, _ := findDefaultRelayServer(next)
		if mgr.SelectedConnectRelayID.Peek() == id {
			mgr.SelectedConnectRelayID.Set(defSrv.ID)
		}
		if mgr.ActiveHostRelayID.Peek() == id {
			mgr.ActiveHostRelayID.Set(defSrv.ID)
			a.MyDeskUI.RelayAddr.Set(defSrv.Addr)
			a.MyDeskUI.RelayToken.Set(defSrv.Token)
			a.ApplyMyDeskRelayConfigLive()
		}
	}

	resMap := copyProbeResultsMap(mgr.ProbeResults.Peek())
	delete(resMap, id)
	mgr.ProbeResults.Set(resMap)
	errMap := copyProbeErrorsMap(mgr.ProbeErrors.Peek())
	delete(errMap, id)
	mgr.ProbeErrors.Set(errMap)

	if a.DraftState != nil && a.DraftState.SelectedDriver.Peek() == "mydesk" {
		if len(next) == 0 {
			a.DraftState.strSig("mydesk", "relay").Set("")
			a.DraftState.strSig("mydesk", "relay_token").Set("")
		} else {
			a.SyncSelectedRelayIntoNewConnDraft(a.DraftState)
		}
	}
	_ = a.SaveVault()
}

// SetDefaultMyDeskRelayServer marks `id` as the default Relay Server for new MyDesk connections.
func (a *AppState) SetDefaultMyDeskRelayServer(id string) {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	list := cloneStoredRelayServers(mgr.Servers.Peek())
	found := false
	for i := range list {
		if list[i].ID == id {
			list[i].IsDefault = true
			found = true
		} else {
			list[i].IsDefault = false
		}
	}
	if !found {
		return
	}
	mgr.Servers.Set(list)
	mgr.SelectedConnectRelayID.Set(id)
	if a.DraftState != nil && a.DraftState.SelectedDriver.Peek() == "mydesk" {
		a.SyncSelectedRelayIntoNewConnDraft(a.DraftState)
	}
	_ = a.SaveVault()
}

// UseMyDeskRelayForLocalHost binds (or unbinds when id == "" or "none") the local MyDesk Host Server
// to register its 9-digit Device ID onto the specified Relay Server.
func (a *AppState) UseMyDeskRelayForLocalHost(id string) {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	if id == "" || id == "none" {
		mgr.ActiveHostRelayID.Set("none")
		a.MyDeskUI.RelayAddr.Set("")
		a.MyDeskUI.RelayToken.Set("")
		a.ApplyMyDeskRelayConfigLive()
		return
	}
	srv, ok := findRelayServerByID(mgr.Servers.Peek(), id)
	if !ok {
		return
	}
	mgr.ActiveHostRelayID.Set(srv.ID)
	a.MyDeskUI.RelayAddr.Set(srv.Addr)
	a.MyDeskUI.RelayToken.Set(srv.Token)
	a.ApplyMyDeskRelayConfigLive()
}

// SelectMyDeskConnectRelay selects which saved Relay Server is used for outbound MyDesk Device-ID connections.
func (a *AppState) SelectMyDeskConnectRelay(id string) {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	srv, ok := a.ResolveMyDeskRelayByIDOrDefault(id)
	if !ok {
		mgr.SelectedConnectRelayID.Set("")
		return
	}
	mgr.SelectedConnectRelayID.Set(srv.ID)
	if a.DraftState != nil && a.DraftState.SelectedDriver.Peek() == "mydesk" {
		a.SyncSelectedRelayIntoNewConnDraft(a.DraftState)
	}
	targetDev := ""
	if a.DraftState != nil {
		targetDev = strings.TrimSpace(a.DraftState.strSig("mydesk", "device_id").Peek())
	}
	a.ProbeMyDeskRelayServerAsync(srv.ID, targetDev)
}

// OpenNewMyDeskConnectionViaRelay opens `New Connection -> Graphical Desktop -> MyDesk` in Relay Device-ID mode
// pre-populated with `relayID` and `deviceID`.
func (a *AppState) OpenNewMyDeskConnectionViaRelay(relayID, deviceID string) {
	if a == nil || a.DraftState == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	d := a.DraftState
	d.ResetForNewConnection("")
	d.SelectCategory(FamilyDesktop)
	d.SelectedDriver.Set("mydesk")
	d.SelectedScheme.Set("mydesk")
	mgr.NewConnMode.Set(myDeskModeRelayID)
	if relayID != "" {
		mgr.SelectedConnectRelayID.Set(relayID)
	}
	a.SyncSelectedRelayIntoNewConnDraft(d)
	if strings.TrimSpace(deviceID) != "" {
		pretty := mydesk.FormatCanonicalDeviceID(deviceID)
		d.strSig("mydesk", "device_id").Set(pretty)
		d.SessionTitle.Set("MyDesk · " + pretty)
	}
	mgr.ModalOpen.Set(false)
	a.NewConnOpen.Set(true)
}

// ProbeAllMyDeskRelayServersAsync probes every saved Relay Server concurrently in the background.
func (a *AppState) ProbeAllMyDeskRelayServersAsync() {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	for _, srv := range mgr.Servers.Peek() {
		a.ProbeMyDeskRelayServerAsync(srv.ID, "")
	}
}

// ProbeMyDeskRelayServerAsync executes MRLY role 0x08 authenticated device discovery & UDP STUN check on `id`.
func (a *AppState) ProbeMyDeskRelayServerAsync(id string, checkDeviceID string) {
	a.probeMyDeskRelayServerInternal(id, checkDeviceID, true)
	a.ensureRelayLivenessMonitor()
}

func (a *AppState) probeMyDeskRelayServerInternal(id string, checkDeviceID string, showBusy bool) {
	if a == nil {
		return
	}
	mgr := a.ensureMyDeskRelayMgr()
	srv, ok := findRelayServerByID(mgr.Servers.Peek(), id)
	if !ok {
		return
	}
	mgr.probeMu.Lock()
	if mgr.probeInFlight == nil {
		mgr.probeInFlight = make(map[string]bool)
	}
	if mgr.probeInFlight[srv.ID] {
		mgr.probeMu.Unlock()
		return
	}
	mgr.probeInFlight[srv.ID] = true
	mgr.probeMu.Unlock()

	if showBusy {
		mgr.ProbeBusyID.Set(srv.ID)
	}

	go func(entry vault.StoredMyDeskRelayServer, targetDev string) {
		defer func() {
			mgr.probeMu.Lock()
			delete(mgr.probeInFlight, entry.ID)
			mgr.probeMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), myDeskProbeTimeout)
		defer cancel()
		res, err := mydesk.ProbeRelayServer(ctx, entry.Addr, entry.Token, strings.TrimSpace(targetDev))
		a.PostUI(func() {
			if showBusy && mgr.ProbeBusyID.Peek() == entry.ID {
				mgr.ProbeBusyID.Set("")
			}
			prevResMap := mgr.ProbeResults.Peek()
			_, wasOnline := prevResMap[entry.ID]
			errMap := copyProbeErrorsMap(mgr.ProbeErrors.Peek())
			resMap := copyProbeResultsMap(prevResMap)
			if err != nil {
				summary := FormatMyDeskErrorSummaryPeek(a, err.Error())
				errMap[entry.ID] = summary
				delete(resMap, entry.ID)
				if wasOnline {
					a.StatusBanner.Set(a.TP("mydesk.relay_lost_banner") + ": " + entry.Addr)
				}
			} else {
				delete(errMap, entry.ID)
				resMap[entry.ID] = res
			}
			mgr.ProbeErrors.Set(errMap)
			mgr.ProbeResults.Set(resMap)
		})
	}(srv, checkDeviceID)
}

func copyProbeResultsMap(in map[string]mydesk.RelayProbeResult) map[string]mydesk.RelayProbeResult {
	out := make(map[string]mydesk.RelayProbeResult, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func copyProbeErrorsMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func formatRelayOptionLabel(srv vault.StoredMyDeskRelayServer) string {
	prefix := ""
	if srv.IsDefault {
		prefix = "* "
	}
	if srv.Name == "" || srv.Name == srv.Addr {
		return prefix + srv.Addr
	}
	return fmt.Sprintf("%s%s (%s)", prefix, srv.Name, srv.Addr)
}

func renderRelayProbeStatusAndDevices(
	app *AppState,
	srv vault.StoredMyDeskRelayServer,
	isBusy bool,
	res mydesk.RelayProbeResult,
	hasRes bool,
	probeErr string,
	hasErr bool,
	onPickDevice func(deviceID string),
) {
	if isBusy {
		ui.Text(app.T("mydesk.relay.probing")).
			Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent), s.SingleLine(true))
		return
	}
	if hasErr && probeErr != "" {
		ui.Text("[ERR] " + probeErr).
			Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
		return
	}
	if !hasRes {
		return
	}

	p2pBadge := app.T("mydesk.relay.udp_ready")
	col := s.Palette.Success
	if !res.UDPAvailable {
		p2pBadge = app.T("mydesk.relay.tcp_only")
		col = s.Palette.Warning
	}
	line := fmt.Sprintf("[OK] %s · %.1fms · %s · %s: %d",
		app.T("mydesk.relay.auth_ok"),
		res.RTTMillis,
		p2pBadge,
		app.T("mydesk.relay.online_cnt"),
		res.OnlineCount,
	)
	if res.TargetDeviceID != "" {
		if res.TargetOnline {
			line += " · [" + res.TargetDeviceID + " " + app.T("mydesk.relay.target_online") + "]"
		} else {
			line += " · [" + res.TargetDeviceID + " " + app.T("mydesk.relay.target_offline") + "]"
			col = s.Palette.Warning
		}
	}
	ui.Text(line).Style(s.Font("monospace"), s.FontSize(10), s.TextColor(col), s.Width(s.Fill))

	if len(res.OnlineDevices) > 0 && onPickDevice != nil {
		ui.Row().Style(s.Gap(4), s.Wrap(true), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("mydesk.relay.online_devices") + ":").
				Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
			for _, devID := range res.OnlineDevices {
				dID := devID
				GhostPillButton(dID, app.TP("mydesk.relay.pick_device_tip")+" "+dID, true, func() {
					onPickDevice(dID)
				})
			}
		})
	}
}

// RenderMyDeskRelayManagerModal mounts the spacious 660px Multi-Relay Server Registry & Discovery modal dialog.
func RenderMyDeskRelayManagerModal(app *AppState) {
	mgr := app.ensureMyDeskRelayMgr()

	ui.DialogBase(mgr.ModalOpen, func(backdrop, panel ui.Element) {
		backdrop.Style(
			s.Align(s.Center),
			s.Justify(s.Center),
			s.Padding(16),
			s.Background(StudioModalBackdropColor()),
		)
		ApplyResizableStudioPanelStyle(app, panel, "mydesk.relay.mgr_title", 820, 0)

		ui.Column().Style(s.Gap(9), s.Width(s.Fill)).Children(func() {
			// Header
			ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
				ui.Row().Style(s.Gap(7), s.Align(s.Center), s.Grow(1), s.MinWidth(0)).Children(func() {
					ui.Icon(IconRelay).Style(s.Width(15), s.Height(15), s.TextColor(s.Palette.Accent), s.Shrink(0))
					ui.Text(func() string { return app.T("mydesk.relay.mgr_title") }).
						Style(s.FontSize(15.5), s.FontWeight(s.Semibold), s.SingleLine(true))
				})
				ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Shrink(0)).Children(func() {
					GhostPillButton(app.T("mydesk.relay.probe_all_btn"), app.TP("mydesk.relay.probe_all_btn"), false, func() {
						app.ProbeAllMyDeskRelayServersAsync()
					})
					RenderStudioMaximizeIconButton(app, "mydesk.relay.mgr_title", 820, 0)
					GhostIconButton(IconClose, app.TP("conn.close"), false, func() {
						app.CloseMyDeskRelayManagerModal()
					})
				})
			})

			ui.Text(func() string { return app.T("mydesk.relay.pipeline_hint") }).
				Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.Width(s.Fill))

			// Saved Relay Servers List
			ui.ScrollView().Style(
				s.Width(s.Fill),
				s.Height(230),
				s.Padding(6, 10, 6, 6),
				s.Radius(4),
				s.Background(s.Palette.Background),
				s.BorderWidth(1),
				s.BorderColor(s.Palette.Border),
			).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					servers := mgr.Servers.Get()
					activeHostID := mgr.ActiveHostRelayID.Get()
					busyID := mgr.ProbeBusyID.Get()
					resMap := mgr.ProbeResults.Get()
					errMap := mgr.ProbeErrors.Get()

					if len(servers) == 0 {
						ui.Column().Style(s.Width(s.Fill), s.Padding(16), s.Align(s.Center), s.Gap(4)).Children(func() {
							ui.Text(app.T("mydesk.relay.empty_list")).
								Style(s.FontSize(12), s.TextColor(s.Palette.TextMuted))
						})
						return
					}

					ui.Column().Style(s.Gap(6), s.Width(s.Fill)).Children(func() {
						for _, item := range servers {
							srv := item
							isHost := srv.ID == activeHostID
							isBusy := busyID == srv.ID
							res, hasRes := resMap[srv.ID]
							pErr, hasErr := errMap[srv.ID]

							borderCol := s.Palette.Border
							if srv.IsDefault {
								borderCol = s.Palette.Accent
							}
							ui.Column().Style(
								s.Width(s.Fill),
								s.Padding(8, 10),
								s.Gap(5),
								s.Radius(4),
								s.Background(s.Palette.Surface),
								s.BorderWidth(1),
								s.BorderColor(borderCol),
							).Children(func() {
								ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Gap(8), s.Width(s.Fill)).Children(func() {
									ui.Column().Style(s.Grow(1), s.MinWidth(0), s.Gap(2)).Children(func() {
										ui.Row().Style(s.Gap(6), s.Align(s.Center), s.Wrap(true)).Children(func() {
											ui.Text(srv.Name).
												Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.SingleLine(true))
											if srv.IsDefault {
												ui.Text("[" + app.T("mydesk.relay.badge_default") + "]").
													Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Accent))
											}
											if isHost {
												ui.Text("[" + app.T("mydesk.relay.badge_host") + "]").
													Style(s.Font("monospace"), s.FontSize(10), s.TextColor(s.Palette.Success))
											}
										})
										ui.Text(srv.Addr).
											Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
									})

									ui.Row().Style(s.Gap(4), s.Align(s.Center), s.Wrap(true), s.Shrink(0)).Children(func() {
										GhostPillButton(app.T("mydesk.relay.btn_test"), srv.Addr, isBusy, func() {
											app.ProbeMyDeskRelayServerAsync(srv.ID, "")
										})
										hostLbl := app.T("mydesk.relay.btn_use_host")
										if isHost {
											hostLbl = app.T("mydesk.relay.btn_unbind_host")
										}
										GhostPillButton(hostLbl, app.TP("mydesk.relay.use_host_tip"), isHost, func() {
											if isHost {
												app.UseMyDeskRelayForLocalHost("none")
											} else {
												app.UseMyDeskRelayForLocalHost(srv.ID)
											}
										})
										if !srv.IsDefault {
											GhostPillButton(app.T("mydesk.relay.btn_default"), srv.Name, false, func() {
												app.SetDefaultMyDeskRelayServer(srv.ID)
											})
										}
										GhostIconButton(IconEdit, app.TP("common.edit"), false, func() {
											app.StartEditMyDeskRelayServer(srv.ID)
										})
										GhostIconButton(IconTrash, app.TP("common.delete"), false, func() {
											app.DeleteMyDeskRelayServer(srv.ID)
										})
									})
								})

								renderRelayProbeStatusAndDevices(app, srv, isBusy, res, hasRes, pErr, hasErr, nil)
							})
						}
					})
				})
			})

			ui.Divider()

			// Add / Edit Relay Server Form
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				editingID := mgr.EditingID.Get()
				formHeading := app.T("mydesk.relay.form_add")
				if editingID != "" {
					formHeading = app.T("mydesk.relay.form_edit")
				}
				ui.Row().Style(s.Justify(s.SpaceBetween), s.Align(s.Center), s.Width(s.Fill)).Children(func() {
					ui.Text(formHeading).Style(s.FontSize(12.5), s.FontWeight(s.Semibold))
					if editingID != "" {
						GhostPillButton(app.T("mydesk.relay.btn_new"), "", false, func() {
							app.StartNewMyDeskRelayDraft()
						})
					}
				})
			})

			submitRelay := func() {
				_, _ = app.AddOrSaveMyDeskRelayServer(
					mgr.DraftName.Peek(),
					mgr.DraftAddr.Peek(),
					mgr.DraftToken.Peek(),
				)
			}

			ui.Row().Style(s.Gap(8), s.Align(s.Start), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.relay.field_name") }).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(mgr.DraftName).
						Placeholder(app.TP("mydesk.relay.placeholder_name")).
						OnSubmit(submitRelay).
						Style(s.Width(s.Fill))
				})
				ui.Column().Style(s.Gap(3), s.Grow(2), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.relay.field_addr") + " *" }).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					ui.TextInput(mgr.DraftAddr).
						Placeholder("203.0.113.10:21118").
						OnSubmit(submitRelay).
						Style(s.Font("monospace"), s.Width(s.Fill))
				})
			})

			ui.Row().Style(s.Gap(8), s.Align(s.End), s.Width(s.Fill)).Children(func() {
				ui.Column().Style(s.Gap(3), s.Grow(1), s.Basis(0), s.MinWidth(0)).Children(func() {
					ui.Text(func() string { return app.T("mydesk.relay.field_token") }).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
					PasswordInputWithEye(app, mgr.DraftToken, PasswordInputOptions{
						Placeholder: app.TP("mydesk.relay.placeholder_token"),
						Font:        "monospace",
						FontSize:    11,
						Height:      28,
						OnSubmit:    submitRelay,
						OuterStyle:  []s.Attr{s.Width(s.Fill)},
					})
				})
				ui.PrimaryButton(app.T("mydesk.relay.btn_save_test")).OnClick(submitRelay)
			})

			ui.Show(func() bool { return mgr.DraftError.Get() != "" }, func() {
				ui.Text(mgr.DraftError).Style(s.FontSize(11), s.TextColor(s.Palette.Danger), s.Width(s.Fill))
			})
		})
	})
}
