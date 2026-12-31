// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file topology_view.go
 * @brief Unified 4-Column Network Topology Studio (Local Host -> Mesh & Relay Fabrics ->
 *        Bastion & Multi-Hop Relays -> Targets & Mesh Peers) using a single reusable
 *        workspace tab or embedded pane across WireGuard, MyDesk Relay, and Forwarding Chains.
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"net/url"
	"sort"
	"strings"
	"sync"

	s "github.com/scriptk1d/nothing/style"
	"github.com/scriptk1d/nothing/ui"

	"myterm/pkg/geoip"
	"myterm/pkg/relay"
	"myterm/pkg/vault"
	"myterm/pkg/wireguard"
)

const (
	// TabKindTopology identifies the unified network topology workspace tab.
	TabKindTopology TabKind = "topology"

	TopoScopeAll       = "all"
	TopoScopeWireGuard = "wireguard"
	TopoScopeBastion   = "bastion"
	TopoScopeRelay     = "relay"
)

// TopologyNodeKind categorizes nodes placed in the 4-column dataflow DAG.
type TopologyNodeKind string

const (
	TopoNodeLocalHost   TopologyNodeKind = "local_host"
	TopoNodeLocalListen TopologyNodeKind = "local_listener"
	TopoNodeWGServer    TopologyNodeKind = "wg_server"
	TopoNodeWGClient    TopologyNodeKind = "wg_client"
	TopoNodeMyDeskRelay TopologyNodeKind = "mydesk_relay"
	TopoNodeMyDeskHost  TopologyNodeKind = "mydesk_host"
	TopoNodeCFTunnel    TopologyNodeKind = "cf_tunnel"
	TopoNodeSSHJump     TopologyNodeKind = "ssh_jump"
	TopoNodeChainHop    TopologyNodeKind = "chain_hop"
	TopoNodeRelayRule   TopologyNodeKind = "relay_rule"
	TopoNodeWGPeer      TopologyNodeKind = "wg_peer"
	TopoNodeSession     TopologyNodeKind = "session"
	TopoNodeBookmark    TopologyNodeKind = "bookmark"
)

// TopologyStatus normalizes node and edge health states for color coding.
type TopologyStatus string

const (
	TopoStatusOnline TopologyStatus = "online"
	TopoStatusIdle   TopologyStatus = "idle"
	TopoStatusError  TopologyStatus = "error"
	TopoStatusSaved  TopologyStatus = "saved"
)

// TopologyNode represents one node in the unified 4-column DAG.
type TopologyNode struct {
	ID          string
	Column      int // 0..3
	Kind        TopologyNodeKind
	Domain      string // "core", "wireguard", "bastion", "relay"
	Title       string
	Subtitle    string
	Address     string
	Badge       string
	ScopeLabel  string
	Status      TopologyStatus
	LatencyText string
	TrafficText string
	RefID       string // underlying profile/rule/bookmark/tab ID
	RawURI      string
	Running     bool

	Collapsible    bool
	Collapsed      bool
	HiddenChildren int

	// Computed layout coordinates in logical canvas units.
	X float32
	Y float32
	W float32
	H float32
}

// TopologyEdge represents a directed connectivity edge between two DAG nodes.
type TopologyEdge struct {
	ID     string
	FromID string
	ToID   string
	Label  string
	Active bool
	Domain string
}

// TopologyGraph is a pure immutable snapshot produced by BuildUnifiedTopologyGraph.
type TopologyGraph struct {
	Scope       string
	ShowSaved   bool
	Query       string
	Nodes       []TopologyNode
	Edges       []TopologyEdge
	CanvasW     float32
	CanvasH     float32
	Counts      map[string]int
	ColumnCount [4]int
}

// TopologyUIState holds reactive state for the single reusable Network Topology Studio.
type TopologyUIState struct {
	app            *AppState
	FocusScope     *ui.Signal[string]
	ShowSaved      *ui.Signal[bool]
	SearchQuery    *ui.Signal[string]
	ZoomPercent    *ui.Signal[int]
	PanX           *ui.Signal[float32]
	PanY           *ui.Signal[float32]
	NodeOffsets    *ui.Signal[map[string]topoPoint]
	CollapsedIDs   *ui.Signal[map[string]bool]
	SelectedNodeID *ui.Signal[string]
	Revision       *ui.Signal[int]
	ModalOpen      *ui.Signal[bool]
	viewportW      float32
	viewportH      float32
	lastFitKey     string
}

var (
	topoUIMapMu sync.Mutex
	topoUIMap   = map[*AppState]*TopologyUIState{}
)

// TopologyState returns (and lazily initializes) the TopologyUIState bound to app.
func TopologyState(app *AppState) *TopologyUIState {
	topoUIMapMu.Lock()
	defer topoUIMapMu.Unlock()
	if st, ok := topoUIMap[app]; ok && st != nil {
		return st
	}
	st := &TopologyUIState{
		app:            app,
		FocusScope:     ui.NewSignal(TopoScopeAll),
		ShowSaved:      ui.NewSignal(true),
		SearchQuery:    ui.NewSignal(""),
		ZoomPercent:    ui.NewSignal(95),
		PanX:           ui.NewSignal[float32](36),
		PanY:           ui.NewSignal[float32](38),
		NodeOffsets:    ui.NewSignalFunc(map[string]topoPoint{}, nil),
		CollapsedIDs:   ui.NewSignalFunc(map[string]bool{}, nil),
		SelectedNodeID: ui.NewSignal(""),
		Revision:       ui.NewSignal(0),
		ModalOpen:      ui.NewSignal(false),
		viewportW:      1040,
		viewportH:      720,
	}
	topoUIMap[app] = st
	return st
}

func (st *TopologyUIState) bump() {
	if st == nil || st.Revision == nil {
		return
	}
	st.Revision.Set(st.Revision.Peek() + 1)
}

// normalizeTopologyScope maps any unknown scope string to TopoScopeAll.
func normalizeTopologyScope(scope string) string {
	switch strings.ToLower(strings.TrimSpace(scope)) {
	case TopoScopeWireGuard, "wg", "mesh":
		return TopoScopeWireGuard
	case TopoScopeBastion, "jump", "chain", "chains", "tunnel", "tunnels":
		return TopoScopeBastion
	case TopoScopeRelay, "mydesk", "mrly", "cf":
		return TopoScopeRelay
	default:
		return TopoScopeAll
	}
}

// OpenNetworkTopology opens or focuses the single unified Main-View Network Topology tab and sets its active scope.
func (a *AppState) OpenNetworkTopology(focusScope string) *TabSession {
	if a == nil {
		return nil
	}
	scope := normalizeTopologyScope(focusScope)
	st := TopologyState(a)
	st.FocusScope.Set(scope)
	st.bump()

	for _, other := range a.Tabs.Peek() {
		if other != nil && other.Kind == TabKindRemoteTopo {
			a.CloseTab(other.ID)
		}
	}
	for _, existing := range a.Tabs.Peek() {
		if existing != nil && existing.Kind == TabKindTopology {
			if existing.Title != nil && (existing.CustomTitleLocked == nil || !existing.CustomTitleLocked.Peek()) {
				existing.Title.Set(a.TP("topo.tab_title"))
			}
			if existing.Subtitle != nil {
				existing.Subtitle.Set(a.TP("topo.subtitle"))
			}
			a.SetActiveTab(existing.ID)
			return existing
		}
	}

	return a.insertTopologyTab(scope)
}

func (a *AppState) insertTopologyTab(scope string) *TabSession {
	tab := a.newBlankTab(a.TP("topo.tab_title"), a.TP("topo.subtitle"), "topology://network", "#74c7ec", ViewModeVT)
	tab.Kind = TabKindTopology
	tab.Connecting.Set(false)
	tab.Disconnected.Set(false)
	tab.StateText.Set("ready")
	tab.StatsText.Set("")
	a.mountTab(tab)
	st := TopologyState(a)
	st.FocusScope.Set(normalizeTopologyScope(scope))
	st.bump()
	return tab
}

// BuildUnifiedTopologyGraph constructs the 4-column left-to-right dataflow DAG
// uniting local listeners, WireGuard mesh, MyDesk relays, SSH jump hosts, forwarding chains,
// and target sessions/bookmarks.
func BuildUnifiedTopologyGraph(app *AppState, scope string, showSaved bool) TopologyGraph {
	return BuildUnifiedTopologyGraphFiltered(app, scope, showSaved, "")
}

// BuildUnifiedTopologyGraphFiltered builds the DAG with scope, active/saved, and search filters.
func BuildUnifiedTopologyGraphFiltered(app *AppState, scope string, showSaved bool, query string) TopologyGraph {
	normScope := normalizeTopologyScope(scope)
	q := strings.ToLower(strings.TrimSpace(query))

	allNodes := make([]TopologyNode, 0, 24)
	allEdges := make([]TopologyEdge, 0, 32)
	nodeSet := make(map[string]int, 32)
	edgeSet := make(map[string]bool, 32)

	addNode := func(n TopologyNode) {
		if _, exists := nodeSet[n.ID]; exists {
			return
		}
		nodeSet[n.ID] = len(allNodes)
		allNodes = append(allNodes, n)
	}
	addEdge := func(fromID, toID, label, domain string, active bool) {
		if fromID == "" || toID == "" || fromID == toID {
			return
		}
		if _, ok := nodeSet[fromID]; !ok {
			return
		}
		if _, ok := nodeSet[toID]; !ok {
			return
		}
		eid := fromID + "->" + toID + ":" + label
		if edgeSet[eid] {
			return
		}
		edgeSet[eid] = true
		allEdges = append(allEdges, TopologyEdge{
			ID:     eid,
			FromID: fromID,
			ToID:   toID,
			Label:  label,
			Active: active,
			Domain: domain,
		})
	}

	rootID := "local:myterm"
	addNode(TopologyNode{
		ID:       rootID,
		Column:   0,
		Kind:     TopoNodeLocalHost,
		Domain:   "core",
		Title:    app.T("topo.local_root"),
		Subtitle: "myterm workbench",
		Address:  "localhost",
		Badge:    "HOST",
		Status:   TopoStatusOnline,
		Running:  true,
	})

	if app != nil {
		// 1. WireGuard Built-in Server + Tenants + Client Tunnels
		wgMgr := wireguard.DefaultManager
		wgUI := WireGuardState(app)
		if wgMgr != nil {
			if srv := wgMgr.Server(); srv != nil {
				snap := srv.StatusSnapshot()
				if snap.Running || showSaved {
					listenNodeID := "listen:wg-srv"
					wgSrvID := "wg:server"
					port := snap.ActualPort
					if port == 0 && wgUI != nil && wgUI.ServerPort != nil {
						fmt.Sscanf(strings.TrimSpace(wgUI.ServerPort.Peek()), "%d", &port)
					}
					if port == 0 {
						port = 51820
					}
					listenAddr := fmt.Sprintf(":%d/udp", port)
					status := TopoStatusSaved
					if snap.Running {
						status = TopoStatusOnline
					} else if snap.LastError != "" {
						status = TopoStatusError
					}
					addNode(TopologyNode{
						ID:       listenNodeID,
						Column:   0,
						Kind:     TopoNodeLocalListen,
						Domain:   TopoScopeWireGuard,
						Title:    "WireGuard UDP",
						Subtitle: "Built-in Mesh Listener",
						Address:  listenAddr,
						Badge:    "UDP",
						Status:   status,
						Running:  snap.Running,
					})
					subnet := snap.SubnetCIDR
					if subnet == "" && wgUI != nil && wgUI.ServerSubnet != nil {
						subnet = strings.TrimSpace(wgUI.ServerSubnet.Peek())
					}
					if subnet == "" {
						subnet = "10.66.66.1/24"
					}
					modeBadge := app.T("topo.scope_app_badge")
					if snap.Mode == "tun" {
						modeBadge = app.T("topo.scope_tun_badge")
					}
					addNode(TopologyNode{
						ID:          wgSrvID,
						Column:      1,
						Kind:        TopoNodeWGServer,
						Domain:      TopoScopeWireGuard,
						Title:       "WireGuard Mesh Switch",
						Subtitle:    fmt.Sprintf("%d/%d online", snap.OnlinePeers, snap.TotalPeers),
						Address:     subnet,
						Badge:       "WG",
						ScopeLabel:  modeBadge,
						Status:      status,
						TrafficText: fmt.Sprintf("TX %s / RX %s", formatWGBytes(snap.TotalTxBytes), formatWGBytes(snap.TotalRxBytes)),
						Running:     snap.Running,
					})
					addEdge(rootID, listenNodeID, "WG", TopoScopeWireGuard, snap.Running)
					addEdge(listenNodeID, wgSrvID, fmt.Sprintf(":%d", port), TopoScopeWireGuard, snap.Running)

					for _, p := range snap.Peers {
						if !p.Online && !showSaved {
							continue
						}
						peerID := "wg:peer:" + p.ID
						pStatus := TopoStatusIdle
						if !p.Enabled {
							pStatus = TopoStatusSaved
						} else if p.Online {
							pStatus = TopoStatusOnline
						}
						ep := p.Endpoint
						if ep == "" {
							ep = p.Address
						}
						addNode(TopologyNode{
							ID:          peerID,
							Column:      3,
							Kind:        TopoNodeWGPeer,
							Domain:      TopoScopeWireGuard,
							Title:       p.Name,
							Subtitle:    ep,
							Address:     p.Address,
							Badge:       "PEER",
							ScopeLabel:  "WG Tenant",
							Status:      pStatus,
							LatencyText: formatWGHandshake(p.LastHandshake, app.T("wg.never")),
							TrafficText: fmt.Sprintf("TX %s / RX %s", formatWGBytes(p.TxBytes), formatWGBytes(p.RxBytes)),
							RefID:       p.ID,
							Running:     p.Online,
						})
						addEdge(wgSrvID, peerID, p.Address, TopoScopeWireGuard, p.Online)
					}
				}
			}

			wgClientByName := map[string]string{}
			for _, prof := range wgMgr.Profiles() {
				cs := wgMgr.Status(prof.ID)
				if !cs.Running && !showSaved {
					continue
				}
				cid := "wg:client:" + prof.ID
				wgClientByName[strings.ToLower(prof.Name)] = cid
				wgClientByName[strings.ToLower(prof.ID)] = cid
				status := TopoStatusSaved
				if cs.Running && cs.Online {
					status = TopoStatusOnline
				} else if cs.Running {
					status = TopoStatusIdle
				} else if cs.LastError != "" {
					status = TopoStatusError
				}
				scopeBadge := app.T("topo.scope_app_badge")
				if cs.EffectiveMode == "tun" || strings.EqualFold(prof.Scope, "tun") {
					scopeBadge = app.T("topo.scope_tun_badge")
				}
				addr := cs.InterfaceIP
				if addr == "" {
					addr = prof.Endpoint
				}
				addNode(TopologyNode{
					ID:          cid,
					Column:      1,
					Kind:        TopoNodeWGClient,
					Domain:      TopoScopeWireGuard,
					Title:       "wg://" + prof.Name,
					Subtitle:    prof.Endpoint,
					Address:     addr,
					Badge:       "WG",
					ScopeLabel:  scopeBadge,
					Status:      status,
					LatencyText: formatWGHandshake(cs.LastHandshake, app.T("wg.never")),
					TrafficText: fmt.Sprintf("TX %s / RX %s", formatWGBytes(cs.TxBytes), formatWGBytes(cs.RxBytes)),
					RefID:       prof.ID,
					Running:     cs.Running,
				})
				addEdge(rootID, cid, "wg://"+prof.Name, TopoScopeWireGuard, cs.Running)
			}

			// 2. MyDesk Local Host, Built-in Relay Hub & Configured Public Relay Servers
			if app.MyDeskUI != nil {
				hubRunning := app.MyDeskUI.HubRunning != nil && app.MyDeskUI.HubRunning.Peek()
				hubAddr := ""
				if app.MyDeskUI.HubListenAddr != nil {
					hubAddr = strings.TrimSpace(app.MyDeskUI.HubListenAddr.Peek())
				}
				if hubAddr == "" && app.MyDeskUI.HubBindAddr != nil {
					hubAddr = strings.TrimSpace(app.MyDeskUI.HubBindAddr.Peek())
				}
				if hubRunning || (showSaved && hubAddr != "") {
					hubID := "listen:mrly-hub"
					st := TopoStatusSaved
					if hubRunning {
						st = TopoStatusOnline
					}
					addNode(TopologyNode{
						ID:       hubID,
						Column:   0,
						Kind:     TopoNodeLocalListen,
						Domain:   TopoScopeRelay,
						Title:    "MRLY Relay Hub",
						Subtitle: "Built-in NAT Relay",
						Address:  hubAddr,
						Badge:    "MRLY",
						Status:   st,
						Running:  hubRunning,
					})
					addEdge(rootID, hubID, "MRLY", TopoScopeRelay, hubRunning)
				}

				hostRunning := app.MyDeskUI.Running != nil && app.MyDeskUI.Running.Peek()
				devID := ""
				if app.MyDeskUI.DeviceID != nil {
					devID = strings.TrimSpace(app.MyDeskUI.DeviceID.Peek())
				}
				if hostRunning || (showSaved && devID != "") {
					hostID := "mydesk:host"
					st := TopoStatusSaved
					if hostRunning {
						st = TopoStatusOnline
					}
					addNode(TopologyNode{
						ID:       hostID,
						Column:   1,
						Kind:     TopoNodeMyDeskHost,
						Domain:   TopoScopeRelay,
						Title:    "MyDesk Host",
						Subtitle: "Controlled Desktop",
						Address:  devID,
						Badge:    "MRDP",
						Status:   st,
						Running:  hostRunning,
					})
					addEdge(rootID, hostID, devID, TopoScopeRelay, hostRunning)
				}

				if rm := app.MyDeskUI.RelayMgr; rm != nil && rm.Servers != nil {
					probeResults := map[string]struct {
						ok  bool
						rtt int64
						p2p bool
						cnt int
					}{}
					if rm.ProbeResults != nil {
						for k, pr := range rm.ProbeResults.Peek() {
							probeResults[k] = struct {
								ok  bool
								rtt int64
								p2p bool
								cnt int
							}{ok: pr.AuthOK, rtt: int64(pr.RTTMillis), p2p: pr.UDPAvailable, cnt: len(pr.OnlineDevices)}
						}
					}
					for _, srv := range rm.Servers.Peek() {
						if !showSaved && !probeResults[srv.ID].ok {
							continue
						}
						rid := "mydesk:relay:" + srv.ID
						pr, hasProbe := probeResults[srv.ID]
						st := TopoStatusSaved
						latText := ""
						scopeBadge := app.T("topo.relay_badge")
						if hasProbe {
							if pr.ok {
								st = TopoStatusOnline
								latText = fmt.Sprintf("%d ms", pr.rtt)
								if pr.p2p {
									scopeBadge = app.T("topo.p2p_badge")
								}
							} else {
								st = TopoStatusError
							}
						}
						addNode(TopologyNode{
							ID:          rid,
							Column:      1,
							Kind:        TopoNodeMyDeskRelay,
							Domain:      TopoScopeRelay,
							Title:       srv.Name,
							Subtitle:    srv.Addr,
							Address:     srv.Addr,
							Badge:       "MRLY",
							ScopeLabel:  scopeBadge,
							Status:      st,
							LatencyText: latText,
							RefID:       srv.ID,
							Running:     pr.ok,
						})
						addEdge(rootID, rid, "MRLY", TopoScopeRelay, pr.ok)
					}
				}
			}

			// 3. Cloudflare Tunnel Hub (if active or saved)
			if app.CFTunnelMgr != nil {
				for _, cs := range app.CFTunnelMgr.Snapshots() {
					cfRunning := cs.Status == "online" || cs.Status == "starting" || cs.PublicURL != ""
					if !cfRunning && !showSaved {
						continue
					}
					cfID := "cf:tunnel:" + cs.ID
					st := TopoStatusSaved
					if cfRunning {
						st = TopoStatusOnline
					}
					addNode(TopologyNode{
						ID:       cfID,
						Column:   1,
						Kind:     TopoNodeCFTunnel,
						Domain:   TopoScopeRelay,
						Title:    "Cloudflare Tunnel",
						Subtitle: cs.Name,
						Address:  cs.PublicURL,
						Badge:    "CF",
						Status:   st,
						RefID:    cs.ID,
						Running:  cfRunning,
					})
					addEdge(rootID, cfID, "HTTPS", TopoScopeRelay, cfRunning)
				}
			}

			// 4. ChainService Multi-Hop Forwarding Chains (Col 0 listener -> Col 2 hops -> Col 3 targets)
			chainState := map[string]relay.ChainServiceSnapshot{}
			if app.ChainSnapshots != nil {
				for _, cs := range app.ChainSnapshots.Peek() {
					chainState[cs.ID] = cs
				}
			}
			var savedChains []vault.StoredChainServiceRule
			if app.SavedChainServices != nil {
				savedChains = app.SavedChainServices.Peek()
			}
			for _, rule := range savedChains {
				snap, hasSnap := chainState[rule.ID]
				isRunning := hasSnap && snap.State == relay.StateRunning
				if !isRunning && !showSaved {
					continue
				}
				st := TopoStatusSaved
				if isRunning {
					st = TopoStatusOnline
				} else if hasSnap && snap.LastError != "" {
					st = TopoStatusError
				}
				listenID := "listen:chain:" + rule.ID
				addNode(TopologyNode{
					ID:       listenID,
					Column:   0,
					Kind:     TopoNodeLocalListen,
					Domain:   TopoScopeBastion,
					Title:    rule.Name,
					Subtitle: strings.ToUpper(rule.HandlerType) + " / " + strings.ToUpper(rule.ListenerType),
					Address:  rule.ListenAddr,
					Badge:    strings.ToUpper(rule.HandlerType),
					Status:   st,
					RefID:    rule.ID,
					Running:  isRunning,
				})
				addEdge(rootID, listenID, rule.HandlerType, TopoScopeBastion, isRunning)

				prevID := listenID
				for hi, hop := range rule.Hops {
					hopID := fmt.Sprintf("chain:%s:hop:%d", rule.ID, hi)
					hopLabel := hop.Name
					if hopLabel == "" {
						hopLabel = fmt.Sprintf("Hop %d", hi+1)
					}
					nodeAddr := strings.Join(hop.Nodes, ", ")
					addNode(TopologyNode{
						ID:       hopID,
						Column:   2,
						Kind:     TopoNodeChainHop,
						Domain:   TopoScopeBastion,
						Title:    hopLabel,
						Subtitle: rule.Name,
						Address:  nodeAddr,
						Badge:    "HOP",
						Status:   st,
						RefID:    rule.ID,
						Running:  isRunning,
					})
					// Cross-fabric chaining: link wg://<name> hop directly from WireGuard Client node.
					if wgRef := matchWGNodeFromHopNodes(hop.Nodes, wgClientByName); wgRef != "" {
						addEdge(wgRef, hopID, "wg://", TopoScopeWireGuard, isRunning)
					}
					addEdge(prevID, hopID, fmt.Sprintf("hop %d", hi+1), TopoScopeBastion, isRunning)
					prevID = hopID
				}
				for ti, tgt := range rule.Targets {
					tid := fmt.Sprintf("chain:%s:tgt:%d", rule.ID, ti)
					addNode(TopologyNode{
						ID:       tid,
						Column:   3,
						Kind:     TopoNodeSession,
						Domain:   TopoScopeBastion,
						Title:    tgt,
						Subtitle: "Chain Target",
						Address:  tgt,
						Badge:    "TGT",
						Status:   st,
						RefID:    rule.ID,
						Running:  isRunning,
					})
					addEdge(prevID, tid, "fwd", TopoScopeBastion, isRunning)
				}
			}

			// 5. Stream Bridge Relay Rules
			relaySnaps := map[string]relay.PipeSnapshot{}
			if app.RelaySnapshots != nil {
				for _, rs := range app.RelaySnapshots.Peek() {
					relaySnaps[rs.ID] = rs
				}
			}
			var savedRelays []vault.StoredRelayRule
			if app.SavedRelays != nil {
				savedRelays = app.SavedRelays.Peek()
			}
			for _, rr := range savedRelays {
				rs, has := relaySnaps[rr.ID]
				isRunning := has && rs.State == relay.StateRunning
				if !isRunning && !showSaved {
					continue
				}
				st := TopoStatusSaved
				if isRunning {
					st = TopoStatusOnline
				}
				rid := "relay:rule:" + rr.ID
				addNode(TopologyNode{
					ID:       rid,
					Column:   2,
					Kind:     TopoNodeRelayRule,
					Domain:   TopoScopeBastion,
					Title:    rr.Name,
					Subtitle: rr.LeftURI + " <-> " + rr.RightURI,
					Address:  rr.RightURI,
					Badge:    "PIPE",
					Status:   st,
					RefID:    rr.ID,
					Running:  isRunning,
				})
				addEdge(rootID, rid, rr.Direction, TopoScopeBastion, isRunning)
			}

			// 6. Bookmarks with jump_host / proxy_url (cross-fabric chaining!)
			if app.Bookmarks != nil && showSaved {
				for _, bm := range app.Bookmarks.Peek() {
					jumpSpec, proxySpec := extractJumpAndProxy(bm.URI, bm.FramerCfg)
					if jumpSpec == "" && proxySpec == "" {
						continue
					}
					bmID := "bm:" + bm.ID
					addNode(TopologyNode{
						ID:       bmID,
						Column:   3,
						Kind:     TopoNodeBookmark,
						Domain:   TopoScopeBastion,
						Title:    bm.Name,
						Subtitle: bm.URI,
						Address:  bm.URI,
						Badge:    strings.ToUpper(schemeOrDefault(bm.URI, "SSH")),
						Status:   TopoStatusSaved,
						RefID:    bm.ID,
						RawURI:   bm.URI,
					})
					upstreamID := rootID
					if wgRef := matchWGNodeFromURI(proxySpec, wgClientByName); wgRef != "" {
						upstreamID = wgRef
					}
					if jumpSpec != "" {
						parts := strings.Split(jumpSpec, ",")
						for ji, jp := range parts {
							jpTrim := strings.TrimSpace(jp)
							if jpTrim == "" {
								continue
							}
							jumpID := "jump:" + strings.ToLower(jpTrim)
							jDomain := TopoScopeBastion
							if strings.HasPrefix(strings.ToLower(jpTrim), "wg://") {
								if wgRef := matchWGNodeFromURI(jpTrim, wgClientByName); wgRef != "" {
									upstreamID = wgRef
									continue
								}
								jDomain = TopoScopeWireGuard
							}
							addNode(TopologyNode{
								ID:       jumpID,
								Column:   2,
								Kind:     TopoNodeSSHJump,
								Domain:   jDomain,
								Title:    jpTrim,
								Subtitle: "SSH Jump Host",
								Address:  jpTrim,
								Badge:    "JUMP",
								Status:   TopoStatusSaved,
							})
							addEdge(upstreamID, jumpID, fmt.Sprintf("J%d", ji+1), jDomain, false)
							upstreamID = jumpID
						}
					}
					addEdge(upstreamID, bmID, "route", TopoScopeBastion, false)
				}
			}

			// 7. Open Remote Sessions (active tabs)
			if app.Tabs != nil {
				for _, tab := range app.Tabs.Peek() {
					if tab == nil || tab.Kind != TabKindSession || tab.IsLocalTerm {
						continue
					}
					jumpSpec, proxySpec := extractJumpAndProxy(tab.RawURI, tab.SavedFramerCfg)
					disc := tab.Disconnected != nil && tab.Disconnected.Peek()
					st := TopoStatusOnline
					if disc {
						st = TopoStatusError
					}
					tid := "tab:" + tab.ID
					title := tab.RawURI
					if tab.Title != nil && strings.TrimSpace(tab.Title.Peek()) != "" {
						title = tab.Title.Peek()
					}
					addNode(TopologyNode{
						ID:       tid,
						Column:   3,
						Kind:     TopoNodeSession,
						Domain:   TopoScopeBastion,
						Title:    title,
						Subtitle: tab.RawURI,
						Address:  tab.RawURI,
						Badge:    strings.ToUpper(schemeOrDefault(tab.RawURI, "SESS")),
						Status:   st,
						RefID:    tab.ID,
						RawURI:   tab.RawURI,
						Running:  !disc,
					})
					upstreamID := rootID
					if wgRef := matchWGNodeFromURI(proxySpec, wgClientByName); wgRef != "" {
						upstreamID = wgRef
					}
					if jumpSpec != "" {
						for ji, jp := range strings.Split(jumpSpec, ",") {
							jpTrim := strings.TrimSpace(jp)
							if jpTrim == "" {
								continue
							}
							if wgRef := matchWGNodeFromURI(jpTrim, wgClientByName); wgRef != "" {
								upstreamID = wgRef
								continue
							}
							jumpID := "jump:" + strings.ToLower(jpTrim)
							addNode(TopologyNode{
								ID:       jumpID,
								Column:   2,
								Kind:     TopoNodeSSHJump,
								Domain:   TopoScopeBastion,
								Title:    jpTrim,
								Subtitle: "SSH Jump Host",
								Address:  jpTrim,
								Badge:    "JUMP",
								Status:   st,
								Running:  !disc,
							})
							addEdge(upstreamID, jumpID, fmt.Sprintf("J%d", ji+1), TopoScopeBastion, !disc)
							upstreamID = jumpID
						}
					}
					addEdge(upstreamID, tid, "live", TopoScopeBastion, !disc)
				}
			}
		}
	}

	counts := map[string]int{
		TopoScopeAll:       len(allNodes),
		TopoScopeWireGuard: 0,
		TopoScopeBastion:   0,
		TopoScopeRelay:     0,
	}
	for _, n := range allNodes {
		if n.Domain == TopoScopeWireGuard || n.Domain == TopoScopeBastion || n.Domain == TopoScopeRelay {
			counts[n.Domain]++
		}
	}

	keepID := map[string]bool{}
	if normScope == TopoScopeAll {
		for _, n := range allNodes {
			keepID[n.ID] = true
		}
	} else {
		keepID[rootID] = true
		for _, n := range allNodes {
			if n.Domain == normScope {
				keepID[n.ID] = true
			}
		}
		if normScope == TopoScopeWireGuard || normScope == TopoScopeRelay {
			changed := true
			for changed {
				changed = false
				for _, e := range allEdges {
					if keepID[e.FromID] && e.FromID != rootID && !keepID[e.ToID] {
						keepID[e.ToID] = true
						changed = true
					}
				}
			}
		}
		for _, e := range allEdges {
			if keepID[e.ToID] && !keepID[e.FromID] {
				keepID[e.FromID] = true
			}
		}
	}

	if q != "" {
		matched := map[string]bool{rootID: true}
		for _, n := range allNodes {
			if !keepID[n.ID] {
				continue
			}
			hay := strings.ToLower(n.Title + " " + n.Subtitle + " " + n.Address + " " + n.Badge + " " + n.ScopeLabel)
			if strings.Contains(hay, q) {
				matched[n.ID] = true
			}
		}
		keepID = matched
	}

	filteredNodes := make([]TopologyNode, 0, len(keepID))
	for _, n := range allNodes {
		if keepID[n.ID] {
			filteredNodes = append(filteredNodes, n)
		}
	}
	filteredEdges := make([]TopologyEdge, 0, len(allEdges))
	for _, e := range allEdges {
		if keepID[e.FromID] && keepID[e.ToID] {
			filteredEdges = append(filteredEdges, e)
		}
	}

	// Apply interactive node collapse state for intermediate hubs (Column >= 1)
	var collapsedMap map[string]bool
	if app != nil {
		collapsedMap = TopologyState(app).CollapsedIDs.Peek()
	}
	outChildren := make(map[string][]string)
	inParents := make(map[string][]string)
	for _, e := range filteredEdges {
		outChildren[e.FromID] = append(outChildren[e.FromID], e.ToID)
		inParents[e.ToID] = append(inParents[e.ToID], e.FromID)
	}
	hiddenByCollapse := make(map[string]bool)
	for i := range filteredNodes {
		n := &filteredNodes[i]
		if n.Column >= 1 && len(outChildren[n.ID]) > 0 {
			n.Collapsible = true
			n.HiddenChildren = len(outChildren[n.ID])
			if collapsedMap[n.ID] {
				n.Collapsed = true
				for _, cid := range outChildren[n.ID] {
					// Hide child if all of its visible parents are collapsed
					allParentsCollapsed := true
					for _, pid := range inParents[cid] {
						if !collapsedMap[pid] {
							allParentsCollapsed = false
							break
						}
					}
					if allParentsCollapsed {
						hiddenByCollapse[cid] = true
					}
				}
			}
		}
	}
	if len(hiddenByCollapse) > 0 {
		visNodes := make([]TopologyNode, 0, len(filteredNodes))
		for _, n := range filteredNodes {
			if !hiddenByCollapse[n.ID] {
				visNodes = append(visNodes, n)
			}
		}
		filteredNodes = visNodes
		visEdges := make([]TopologyEdge, 0, len(filteredEdges))
		for _, e := range filteredEdges {
			if !hiddenByCollapse[e.FromID] && !hiddenByCollapse[e.ToID] {
				visEdges = append(visEdges, e)
			}
		}
		filteredEdges = visEdges
	}

	const (
		colW    float32 = 196
		colGap  float32 = 152
		nodeH   float32 = 58
		nodeGap float32 = 24
		padX    float32 = 56
		padY    float32 = 64
	)
	var colBuckets [4][]int
	var colCounts [4]int
	for i := range filteredNodes {
		c := filteredNodes[i].Column
		if c < 0 {
			c = 0
		} else if c > 3 {
			c = 3
		}
		colBuckets[c] = append(colBuckets[c], i)
		colCounts[c]++
	}

	// Compact empty columns so edges never stretch across empty swimlane voids
	var colX [4]float32
	activeCols := 0
	for c := 0; c < 4; c++ {
		if len(colBuckets[c]) == 0 {
			continue
		}
		colX[c] = padX + float32(activeCols)*(colW+colGap)
		activeCols++
	}
	if activeCols == 0 {
		activeCols = 1
	}

	// Compute max rows across non-root columns first so root & sparse columns vertically center cleanly
	maxRows := 1
	for c := 0; c < 4; c++ {
		if colCounts[c] > maxRows {
			maxRows = colCounts[c]
		}
	}
	totalSpanH := float32(maxRows)*nodeH + float32(max(0, maxRows-1))*nodeGap
	placedY := make(map[string]float32, len(filteredNodes))

	for c := 0; c < 4; c++ {
		idxs := colBuckets[c]
		if len(idxs) == 0 {
			continue
		}
		// Order downstream columns by average parent Y to minimize edge crossings
		if c > 0 {
			sort.SliceStable(idxs, func(a, b int) bool {
				na := filteredNodes[idxs[a]]
				nb := filteredNodes[idxs[b]]
				avgParentY := func(id string) float32 {
					var sum float32
					var cnt int
					for _, pid := range inParents[id] {
						if py, ok := placedY[pid]; ok {
							sum += py
							cnt++
						}
					}
					if cnt == 0 {
						return 99999
					}
					return sum / float32(cnt)
				}
				return avgParentY(na.ID) < avgParentY(nb.ID)
			})
		}
		colSpanH := float32(len(idxs))*nodeH + float32(max(0, len(idxs)-1))*nodeGap
		startY := padY + (totalSpanH-colSpanH)*0.5
		for row, ni := range idxs {
			h := nodeH
			if filteredNodes[ni].Kind == TopoNodeLocalListen {
				h = 48
			}
			y := startY + float32(row)*(nodeH+nodeGap)
			filteredNodes[ni].X = colX[c]
			filteredNodes[ni].Y = y
			filteredNodes[ni].W = colW
			filteredNodes[ni].H = h
			placedY[filteredNodes[ni].ID] = y
		}
	}
	canvasW := padX*2 + float32(activeCols)*colW + float32(max(0, activeCols-1))*colGap
	canvasH := padY*2 + totalSpanH

	return TopologyGraph{
		Scope:       normScope,
		ShowSaved:   showSaved,
		Query:       query,
		Nodes:       filteredNodes,
		Edges:       filteredEdges,
		CanvasW:     canvasW,
		CanvasH:     canvasH,
		Counts:      counts,
		ColumnCount: colCounts,
	}
}

func extractJumpAndProxy(rawURI string, cfg map[string]any) (jumpSpec, proxySpec string) {
	if u, err := url.Parse(strings.TrimSpace(rawURI)); err == nil {
		qv := u.Query()
		if v := strings.TrimSpace(qv.Get("jump_host")); v != "" {
			jumpSpec = v
		}
		if v := strings.TrimSpace(qv.Get("proxy_url")); v != "" {
			proxySpec = v
		}
	}
	if cfg != nil {
		if jumpSpec == "" {
			if v, ok := cfg["jump_host"].(string); ok {
				jumpSpec = strings.TrimSpace(v)
			}
		}
		if proxySpec == "" {
			if v, ok := cfg["proxy_url"].(string); ok {
				proxySpec = strings.TrimSpace(v)
			}
		}
	}
	return jumpSpec, proxySpec
}

func matchWGNodeFromURI(spec string, wgByName map[string]string) string {
	low := strings.ToLower(strings.TrimSpace(spec))
	if !strings.HasPrefix(low, "wg://") {
		return ""
	}
	rest := strings.TrimPrefix(low, "wg://")
	if idx := strings.IndexAny(rest, "/:?#"); idx >= 0 {
		rest = rest[:idx]
	}
	if id, ok := wgByName[rest]; ok {
		return id
	}
	return ""
}

func matchWGNodeFromHopNodes(nodes []string, wgByName map[string]string) string {
	for _, n := range nodes {
		if id := matchWGNodeFromURI(n, wgByName); id != "" {
			return id
		}
	}
	return ""
}

func schemeOrDefault(rawURI, fallback string) string {
	if idx := strings.Index(rawURI, "://"); idx > 0 {
		return rawURI[:idx]
	}
	return fallback
}

func topologyStatusColor(st TopologyStatus) s.Color {
	switch st {
	case TopoStatusOnline:
		return s.Hex("#a6e3a1")
	case TopoStatusIdle:
		return s.Hex("#f9e2af")
	case TopoStatusError:
		return s.Hex("#f38ba8")
	default:
		return s.Hex("#6c7086")
	}
}

func topologyStatusLabel(app *AppState, st TopologyStatus) string {
	switch st {
	case TopoStatusOnline:
		return app.T("topo.status_online")
	case TopoStatusIdle:
		return app.T("topo.status_idle")
	case TopoStatusError:
		return app.T("topo.status_error")
	default:
		return app.T("topo.status_saved")
	}
}

// ZoomCanvasAt adjusts ZoomPercent on the Fabric Topology canvas while anchoring (anchorX, anchorY).
func (st *TopologyUIState) ZoomCanvasAt(deltaPct int, anchorX, anchorY float32) {
	if st == nil {
		return
	}
	oldPct := st.ZoomPercent.Peek()
	newPct := min(180, max(35, oldPct+deltaPct))
	if newPct == oldPct {
		return
	}
	oldScale := float32(oldPct) / 100.0
	newScale := float32(newPct) / 100.0
	if oldScale <= 0 {
		oldScale = 1
	}
	panX := st.PanX.Peek()
	panY := st.PanY.Peek()
	graphX := (anchorX - panX) / oldScale
	graphY := (anchorY - panY) / oldScale
	st.ZoomPercent.Set(newPct)
	st.PanX.Set(anchorX - graphX*newScale)
	st.PanY.Set(anchorY - graphY*newScale)
}

// FitToGraph centers and scales the Fabric Topology graph inside the current viewport.
func (st *TopologyUIState) FitToGraph(graph TopologyGraph, inspectorOpen bool) {
	if st == nil || len(graph.Nodes) == 0 {
		return
	}
	vw := st.viewportW
	if vw <= 100 {
		vw = 1040
	}
	if inspectorOpen && vw > 420 {
		vw -= 268
	}
	vh := st.viewportH
	if vh <= 100 {
		vh = 680
	}
	minX, minY := float32(99999), float32(99999)
	maxX, maxY := float32(-99999), float32(-99999)
	for _, n := range graph.Nodes {
		if n.X < minX {
			minX = n.X
		}
		if n.Y < minY {
			minY = n.Y
		}
		if n.X+n.W > maxX {
			maxX = n.X + n.W
		}
		if n.Y+n.H > maxY {
			maxY = n.Y + n.H
		}
	}
	gw := max(120, maxX-minX)
	gh := max(100, maxY-minY)
	availW := max(200, vw-96)
	availH := max(160, vh-120)
	scale := min(availW/gw, availH/gh)
	pct := int(scale * 100)
	pct = min(115, max(45, pct))
	finalScale := float32(pct) / 100.0
	st.ZoomPercent.Set(pct)
	st.PanX.Set((vw-gw*finalScale)*0.5 - minX*finalScale)
	st.PanY.Set(46 + (vh-90-gh*finalScale)*0.5 - minY*finalScale)
}

func fabricNodeAccentColor(n TopologyNode) s.Color {
	switch n.Kind {
	case TopoNodeLocalHost:
		return s.Hex("#3b82f6")
	case TopoNodeLocalListen:
		return s.Hex("#fbbf24")
	case TopoNodeWGServer, TopoNodeWGClient, TopoNodeWGPeer:
		return s.Hex("#22d3ee")
	case TopoNodeMyDeskRelay, TopoNodeMyDeskHost, TopoNodeCFTunnel:
		return s.Hex("#a78bfa")
	case TopoNodeSSHJump, TopoNodeChainHop, TopoNodeRelayRule:
		return s.Hex("#60a5fa")
	default:
		if n.Status == TopoStatusOnline {
			return s.Hex("#34d399")
		}
		if n.Status == TopoStatusError {
			return s.Hex("#f87171")
		}
		return s.Hex("#94a3b8")
	}
}

func fabricEdgeAccentColor(e TopologyEdge) s.Color {
	if !e.Active {
		return s.Hex("#64748b")
	}
	switch e.Domain {
	case "wireguard":
		return s.Hex("#22d3ee")
	case "relay":
		return s.Hex("#a78bfa")
	case "bastion":
		return s.Hex("#60a5fa")
	default:
		return s.Hex("#34d399")
	}
}

func topologyNodeKindLabel(app *AppState, k TopologyNodeKind) string {
	switch k {
	case TopoNodeLocalHost:
		return app.TP("topo.col0_title")
	case TopoNodeLocalListen:
		return "Local Listener"
	case TopoNodeWGServer:
		return "WireGuard Hub"
	case TopoNodeWGClient:
		return "WireGuard Client"
	case TopoNodeWGPeer:
		return "WireGuard Peer"
	case TopoNodeMyDeskRelay:
		return "MyDesk Relay Hub"
	case TopoNodeMyDeskHost:
		return "MyDesk Host"
	case TopoNodeCFTunnel:
		return "Cloudflare Tunnel"
	case TopoNodeSSHJump:
		return "SSH Bastion / Jump"
	case TopoNodeChainHop:
		return "Forwarding Chain Hop"
	case TopoNodeRelayRule:
		return "Port Forward Rule"
	case TopoNodeSession:
		return "Live Session"
	case TopoNodeBookmark:
		return "Saved Target"
	default:
		return string(k)
	}
}

// RenderNetworkTopologyTab renders the unified topology studio as a first-class workspace tab.
func RenderNetworkTopologyTab(app *AppState, _ *TabSession) {
	RenderNetworkTopologyModalOrPane(app)
}

// RenderNetworkTopologyModalOrPane renders the Tunnels & Mesh Topology view using the unified
// ReactFlow-style interactive canvas, draggable semantic node cards, mid-edge protocol badges,
// floating stats/legend/zoom overlays, and collapsible right-side Node Inspector.
func RenderNetworkTopologyModalOrPane(app *AppState) {
	if app == nil {
		return
	}
	st := TopologyState(app)

	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill), s.MinHeight(0),
		s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	).Children(func() {
		// 1. Unified Single-Row 42px Native Toolbar (identical geometry & chip style to Host & NICs Topology)
		renderFabricTopoToolbar(app, st)

		// 2. Main Interactive ReactFlow Canvas + Collapsible Right-Side 268px Node Inspector
		ui.Dynamic(func() {
			_ = app.Locale.Get()
			_ = st.Revision.Get()
			_ = st.CollapsedIDs.Get()
			scope := st.FocusScope.Get()
			showSaved := st.ShowSaved.Get()
			query := st.SearchQuery.Get()

			graph := BuildUnifiedTopologyGraphFiltered(app, scope, showSaved, query)
			inspOpen := st.SelectedNodeID.Get() != ""
			fitKey := fmt.Sprintf("%s|%v|%d|%v", scope, showSaved, len(graph.Nodes), inspOpen)
			if st.lastFitKey != fitKey && len(graph.Nodes) > 0 {
				st.lastFitKey = fitKey
				if len(st.NodeOffsets.Peek()) == 0 {
					st.FitToGraph(graph, inspOpen)
				}
			}

			ui.Row().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Gap(0)).Children(func() {
				if len(graph.Nodes) <= 1 && scope != TopoScopeAll {
					ui.Box().Style(s.Grow(1), s.Height(s.Fill), s.MinWidth(0)).Children(func() {
						renderTopologyEmptyState(app, st)
					})
				} else {
					renderFabricTopoCanvas(app, st, graph)
				}

				// Collapsible Right 268px Node Inspector (only shown when a node is selected, matching Host & NICs view)
				ui.Dynamic(func() {
					selID := st.SelectedNodeID.Get()
					if selID == "" {
						return
					}
					var selNode *TopologyNode
					for i := range graph.Nodes {
						if graph.Nodes[i].ID == selID {
							selNode = &graph.Nodes[i]
							break
						}
					}
					if selNode != nil {
						renderFabricTopoInspector(app, st, graph, selNode)
					}
				})
			})
		})
	})
}

func renderFabricTopoToolbar(app *AppState, st *TopologyUIState) {
	ui.Row().Style(
		s.Width(s.Fill), s.Height(42), s.Shrink(0), s.Padding(0, 12),
		s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Left: Unified Mode Switcher + Scope filter chips + Saved toggle chip
		ui.Row().Style(s.Align(s.Center), s.Gap(6), s.MinWidth(0)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				renderUnifiedTopoModeSwitcher(app, "fabric", func(mode string) {
					if mode == "host" {
						rst := RemoteTopoState(app)
						if rst.ViewMode != nil {
							rst.ViewMode.Set("host")
						}
						if own := app.findOpenTopologyTabPeek(TabKindTopology); own != nil && own.Kind == TabKindTopology {
							app.OpenRemoteHostTopology(nil)
						} else {
							app.syncRemoteTopoTabTitleAndSubtitle()
							app.RefreshRemoteHostTopology()
						}
					}
				})
			})

			ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))

			ui.Dynamic(func() {
				_ = app.Locale.Get()
				_ = st.Revision.Get()
				scope := st.FocusScope.Get()
				showSaved := st.ShowSaved.Get()
				query := st.SearchQuery.Get()
				graph := BuildUnifiedTopologyGraphFiltered(app, scope, showSaved, query)

				scopeChip := func(key, label string) {
					active := scope == key
					lbl := fmt.Sprintf("%s %d", label, graph.Counts[key])
					bg := s.Palette.Background
					bd := s.Palette.BorderStrong
					fg := s.Palette.TextMuted
					if active {
						bg = s.Palette.Accent.Alpha(0.16)
						bd = s.Palette.Accent
						fg = s.Palette.Text
					}
					ui.ButtonBase().OnClick(func() {
						st.FocusScope.Set(key)
						st.NodeOffsets.Set(map[string]topoPoint{})
						st.bump()
					}).Style(
						s.Height(24), s.Padding(0, 8), s.Radius(4), s.Shrink(0),
						s.Align(s.Center), s.Justify(s.Center),
						s.Background(bg), s.BorderWidth(1), s.BorderColor(bd),
						s.Hover(s.Background(s.Palette.SurfaceHover), s.TextColor(s.Palette.Text)),
						s.Cursor(s.CursorPointer),
					).Children(func() {
						ui.Text(lbl).Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(fg), s.NoWrap(true))
					})
				}

				ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
					scopeChip(TopoScopeAll, app.T("topo.scope_all"))
					scopeChip(TopoScopeWireGuard, app.T("topo.scope_wireguard"))
					scopeChip(TopoScopeBastion, app.T("topo.scope_bastion"))
					scopeChip(TopoScopeRelay, app.T("topo.scope_relay"))

					toggleLbl := app.T("topo.filter_active")
					if showSaved {
						toggleLbl = app.T("topo.filter_saved")
					}
					ChipButton(toggleLbl, toggleLbl, showSaved, func() {
						st.ShowSaved.Set(!showSaved)
						st.bump()
					})
				})
			})
		})

		// Right: Search + 1-Click OS Window Detach + Refresh
		ui.Row().Style(s.Align(s.Center), s.Gap(8), s.Shrink(0)).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				ui.TextInput(st.SearchQuery).
					Placeholder(app.TP("topo.search_ph")).
					Style(s.Width(176), s.Height(24), s.FontSize(10.5), s.Radius(4), s.Padding(0, 8))
			})

			renderGeoIPToolbarToggleChip(app)

			ui.Dynamic(func() {
				topoTab := app.findOpenTopologyTabReactive(TabKindTopology)
				if topoTab == nil || app.IsTabDetachedOS(topoTab.ID) {
					return
				}
				ChipButton(app.T("float.os_win_btn"), app.TP("float.os_win_menu"), false, func() {
					if t := app.findOpenTopologyTabPeek(TabKindTopology); t != nil {
						app.DetachTabToOSWindow(t.ID)
					}
				})
			})

			GhostIconButton(IconRefresh, app.TP("topo.refresh"), false, func() {
				st.bump()
			})
		})
	})
}

func renderFabricTopoCanvas(app *AppState, st *TopologyUIState, graph TopologyGraph) {
	nodeByID := make(map[string]TopologyNode, len(graph.Nodes))
	for _, n := range graph.Nodes {
		nodeByID[n.ID] = n
	}

	outSlots := make(map[string][]int)
	inSlots := make(map[string][]int)
	for idx, e := range graph.Edges {
		if _, ok1 := nodeByID[e.FromID]; !ok1 {
			continue
		}
		if _, ok2 := nodeByID[e.ToID]; !ok2 {
			continue
		}
		outSlots[e.FromID] = append(outSlots[e.FromID], idx)
		inSlots[e.ToID] = append(inSlots[e.ToID], idx)
	}
	for k := range outSlots {
		sl := outSlots[k]
		sort.Slice(sl, func(i, j int) bool {
			return nodeByID[graph.Edges[sl[i]].ToID].Y < nodeByID[graph.Edges[sl[j]].ToID].Y
		})
	}
	for k := range inSlots {
		sl := inSlots[k]
		sort.Slice(sl, func(i, j int) bool {
			return nodeByID[graph.Edges[sl[i]].FromID].Y < nodeByID[graph.Edges[sl[j]].FromID].Y
		})
	}
	portYFrac := func(slots []int, edgeIdx int) float32 {
		n := len(slots)
		if n <= 1 {
			return 0.5
		}
		for pos, id := range slots {
			if id == edgeIdx {
				return 0.24 + 0.52*float32(pos)/float32(n-1)
			}
		}
		return 0.5
	}

	var panDragging bool
	var panMoved bool
	var panStartX, panStartY float32
	var panOrigX, panOrigY float32

	canvasRoot := ui.Box().OnScroll(func(se ui.ScrollEvent) bool {
		if (se.Mods&ui.Ctrl != 0 || se.Mods&ui.Cmd != 0) && se.DY != 0 {
			step := 8
			if se.DY > 0 {
				step = -8
			}
			ax, ay := se.X, se.Y
			if ax <= 0 && ay <= 0 {
				ax = st.viewportW * 0.5
				ay = st.viewportH * 0.5
			}
			st.ZoomCanvasAt(step, ax, ay)
			return true
		}
		if se.DX != 0 || se.DY != 0 {
			dx, dy := se.DX, se.DY
			if se.Mods&ui.Shift != 0 && dx == 0 {
				dx, dy = dy, 0
			}
			st.PanX.Set(st.PanX.Peek() - dx)
			st.PanY.Set(st.PanY.Peek() - dy)
			return true
		}
		return false
	}).Style(
		s.Grow(1), s.Height(s.Fill), s.MinWidth(0), s.MinHeight(0),
		s.Position(s.Relative), s.Background(s.Palette.Background),
		s.Overflow(s.Clip),
	)

	canvasRoot.Children(func() {
		// Layer 1: Infinite dot-grid + cubic Bezier edges + blank-canvas drag-to-pan surface
		edgeCanvas := ui.Box().OnPointer(func(ev ui.PointerEvent) {
			switch ev.Kind {
			case ui.PointerPress:
				if ev.Button == 0 || ev.Button == 2 {
					if b := canvasRoot.Bounds(); b.W > 100 && b.H > 100 {
						st.viewportW = b.W
						st.viewportH = b.H
					}
					panDragging = true
					panMoved = false
					panStartX = ev.Window.X
					panStartY = ev.Window.Y
					panOrigX = st.PanX.Peek()
					panOrigY = st.PanY.Peek()
				}
			case ui.PointerMove:
				if panDragging {
					dx := ev.Window.X - panStartX
					dy := ev.Window.Y - panStartY
					if math.Abs(float64(dx)) > 3 || math.Abs(float64(dy)) > 3 {
						panMoved = true
					}
					st.PanX.Set(panOrigX + dx)
					st.PanY.Set(panOrigY + dy)
				}
			case ui.PointerRelease, ui.PointerCancel:
				if panDragging && !panMoved && ev.Kind == ui.PointerRelease && ev.Button == 0 {
					st.SelectedNodeID.Set("")
				}
				panDragging = false
			}
		}).ContextMenu(func(m *ui.Menu) {
			m.Item(app.TP("rtopo.fit_canvas")).OnClick(func() {
				if b := canvasRoot.Bounds(); b.W > 100 && b.H > 100 {
					st.viewportW = b.W
					st.viewportH = b.H
				}
				st.FitToGraph(graph, st.SelectedNodeID.Peek() != "")
			})
			m.Item(app.TP("rtopo.reset_layout")).OnClick(func() {
				st.NodeOffsets.Set(map[string]topoPoint{})
				st.CollapsedIDs.Set(map[string]bool{})
				st.FitToGraph(graph, st.SelectedNodeID.Peek() != "")
				st.bump()
			})
			m.Separator()
			m.Item(app.TP("topo.refresh")).OnClick(func() {
				st.bump()
			})
		}).Style(
			s.Position(s.Absolute),
			s.Left(0), s.Top(0), s.Width(s.Fill), s.Height(s.Fill),
			s.Cursor(s.CursorGrab),
		).Draw(func(p *ui.Painter, r ui.Rect) {
			if r.W > 100 && r.H > 100 {
				st.viewportW = r.W
				st.viewportH = r.H
			}
			scale := float32(st.ZoomPercent.Peek()) / 100.0
			if scale < 0.35 {
				scale = 0.35
			}
			panX := st.PanX.Peek()
			panY := st.PanY.Peek()
			offsets := st.NodeOffsets.Peek()
			selectedID := st.SelectedNodeID.Peek()

			// Infinite ReactFlow dot grid (matches Host & NICs view dot pitch & color)
			step := float32(24) * scale
			if step < 12 {
				step = 12
			}
			ox := float32(math.Mod(float64(panX), float64(step)))
			if ox < 0 {
				ox += step
			}
			oy := float32(math.Mod(float64(panY), float64(step)))
			if oy < 0 {
				oy += step
			}
			dotCol := s.Palette.BorderStrong.Alpha(0.45)
			for gx := r.X + ox; gx < r.X+r.W; gx += step {
				for gy := r.Y + oy; gy < r.Y+r.H; gy += step {
					p.Fill(ui.Rect{X: gx, Y: gy, W: 1.5, H: 1.5}, dotCol, 1)
				}
			}

			// Cubic Bezier Connectivity Edges
			for edgeIdx, e := range graph.Edges {
				fn, ok1 := nodeByID[e.FromID]
				tn, ok2 := nodeByID[e.ToID]
				if !ok1 || !ok2 {
					continue
				}
				fo := offsets[fn.ID]
				to := offsets[tn.ID]
				fx := (fn.X+fo.DX)*scale + panX
				fy := (fn.Y+fo.DY)*scale + panY
				fw := fn.W * scale
				fh := fn.H * scale
				tx := (tn.X+to.DX)*scale + panX
				ty := (tn.Y+to.DY)*scale + panY
				th := tn.H * scale

				col := fabricEdgeAccentColor(e)
				width := float32(1.8)
				incident := selectedID != "" && (e.FromID == selectedID || e.ToID == selectedID)
				if selectedID != "" {
					if incident {
						width = 2.6
					} else {
						col = col.Alpha(0.28)
					}
				} else if !e.Active {
					col = col.Alpha(0.62)
				}

				var path ui.Path
				if absFloat32((fn.X+fo.DX)-(tn.X+to.DX)) < 18 {
					// Same-column vertical edge (e.g. Local Host -> Local Relay Hub)
					downward := ty >= fy
					xMid := r.X + fx + fw*0.5
					y1 := r.Y + fy + fh
					y2 := r.Y + ty
					dirY := float32(1)
					if !downward {
						y1 = r.Y + fy
						y2 = r.Y + ty + th
						dirY = -1
					}
					path.MoveTo(xMid, y1)
					path.LineTo(xMid, y2)
					if !e.Active {
						path.Dash(0, 6*scale, 4*scale)
					}
					p.StrokePath(&path, width, col)

					dotD := max(3, float32(4.5)*scale)
					p.Fill(ui.Rect{X: xMid - dotD*0.5, Y: y1 - dotD*0.5, W: dotD, H: dotD}, col, dotD*0.5)
					aw := float32(6.5) * scale
					ah := float32(4.0) * scale
					var arrow ui.Path
					arrow.MoveTo(xMid, y2)
					arrow.LineTo(xMid-ah, y2-dirY*aw)
					arrow.LineTo(xMid+ah, y2-dirY*aw)
					arrow.Close()
					p.FillPath(&arrow, col)
					continue
				}

				fFrac := portYFrac(outSlots[e.FromID], edgeIdx)
				tFrac := portYFrac(inSlots[e.ToID], edgeIdx)
				x1 := r.X + fx + fw
				y1 := r.Y + fy + fh*fFrac
				x2 := r.X + tx
				y2 := r.Y + ty + th*tFrac
				ctrlOffset := max(36*scale, (x2-x1)*0.46)

				path.MoveTo(x1, y1)
				path.CubeTo(x1+ctrlOffset, y1, x2-ctrlOffset, y2, x2, y2)
				if !e.Active {
					path.Dash(0, 6*scale, 4*scale)
				}
				p.StrokePath(&path, width, col)

				dotD := max(3, float32(4.5)*scale)
				p.Fill(ui.Rect{X: x1 - dotD*0.5, Y: y1 - dotD*0.5, W: dotD, H: dotD}, col, dotD*0.5)

				aw := float32(6.5) * scale
				ah := float32(4.0) * scale
				var arrow ui.Path
				arrow.MoveTo(x2, y2)
				arrow.LineTo(x2-aw, y2-ah)
				arrow.LineTo(x2-aw, y2+ah)
				arrow.Close()
				p.FillPath(&arrow, col)
			}
		})

		ui.Effect(func() {
			_ = st.ZoomPercent.Get()
			_ = st.PanX.Get()
			_ = st.PanY.Get()
			_ = st.NodeOffsets.Get()
			_ = st.SelectedNodeID.Get()
			edgeCanvas.Repaint()
		})

		// Layer 2: Mid-edge protocol pill badges (matching Host & NICs edge badges)
		for edgeIdx, edgeItem := range graph.Edges {
			e := edgeItem
			fn, ok1 := nodeByID[e.FromID]
			tn, ok2 := nodeByID[e.ToID]
			if !ok1 || !ok2 {
				continue
			}
			badgeTxt := strings.TrimSpace(e.Label)
			if badgeTxt == "" {
				badgeTxt = strings.TrimSpace(tn.Badge)
			}
			if badgeTxt == "" || len(outSlots[e.FromID]) > 6 || absFloat32(fn.X-tn.X) < 18 {
				continue
			}
			col := fabricEdgeAccentColor(e)
			fFrac := portYFrac(outSlots[e.FromID], edgeIdx)
			tFrac := portYFrac(inSlots[e.ToID], edgeIdx)

			ui.Row().PassThrough(true).Style(
				s.Position(s.Absolute),
				s.Align(s.Center), s.Justify(s.Center),
				s.Dynamic(func() s.Attr {
					scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
					panX := st.PanX.Get()
					panY := st.PanY.Get()
					offs := st.NodeOffsets.Get()
					fo := offs[fn.ID]
					to := offs[tn.ID]
					x1 := (fn.X+fo.DX+fn.W)*scale + panX
					y1 := (fn.Y+fo.DY+fn.H*fFrac)*scale + panY
					x2 := (tn.X+to.DX)*scale + panX
					y2 := (tn.Y+to.DY+tn.H*tFrac)*scale + panY
					midX := (x1 + x2) * 0.5
					midY := (y1 + y2) * 0.5
					boxW := float32(94) * scale
					boxH := float32(18) * scale
					return s.Of(
						s.Left(midX-boxW*0.5),
						s.Top(midY-boxH*0.5),
						s.Width(boxW),
						s.Height(boxH),
					)
				}),
			).Children(func() {
				ui.Box().Style(
					s.Background(s.Palette.Surface),
					s.BorderColor(col.Alpha(0.70)),
					s.Align(s.Center), s.Justify(s.Center),
					s.MaxWidth(s.Fill),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.Of(
							s.Height(float32(18)*scale),
							s.Padding(0, float32(5.5)*scale),
							s.Radius(float32(4)*scale),
							s.BorderWidth(max(0.6, float32(1.0)*scale)),
						)
					}),
				).Children(func() {
					ui.Text(badgeTxt).Style(
						s.Font("monospace"), s.FontWeight(s.Semibold), s.TextColor(col), s.SingleLine(true),
						s.Dynamic(func() s.Attr {
							scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
							return s.FontSize(float32(9.0) * scale)
						}),
					)
				})
			})
		}

		// Layer 3: Draggable ReactFlow-style Node Cards with Collapse/Expand handles
		for i := range graph.Nodes {
			n := graph.Nodes[i]
			renderFabricTopoNodeCard(app, st, n)
		}

		// Layer 4: Top-Left Floating Stats Pill & Top-Right Floating Legend Pill
		renderFabricTopoFloatingStats(app, graph)
		renderFabricTopoFloatingLegend(app)

		// Layer 5: Bottom-Left Floating Zoom, Fit, Reset & Interaction Hint Bar
		renderFabricTopoFloatingZoom(app, st, graph)
	})
}

func cleanFabricNodeSubtitle(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if qIdx := strings.IndexByte(s, '?'); qIdx > 0 {
		s = s[:qIdx]
	}
	if u, err := url.Parse(s); err == nil && u != nil && u.Scheme != "" && u.Host != "" {
		user := ""
		if u.User != nil {
			user = strings.TrimSpace(u.User.Username())
		}
		if user != "" {
			return u.Scheme + "://" + user + "@" + u.Host
		}
		return u.Scheme + "://" + u.Host
	}
	return s
}

func renderFabricTopoNodeCard(app *AppState, st *TopologyUIState, n TopologyNode) {
	accent := fabricNodeAccentColor(n)
	isListener := n.Kind == TopoNodeLocalListen
	hasLeftStripe := !isListener && n.Kind != TopoNodeLocalHost && (n.Column == 1 || n.Column == 2)
	centered := n.Kind == TopoNodeLocalHost || isListener
	cardRadius := float32(10)
	if isListener {
		cardRadius = 22
	}

	var dragging bool
	var dragMoved bool
	var startMouseX, startMouseY float32
	var origDX, origDY float32

	ui.Box().OnPointer(func(ev ui.PointerEvent) {
		switch ev.Kind {
		case ui.PointerPress:
			if ev.Button == 0 {
				dragging = true
				dragMoved = false
				startMouseX = ev.Window.X
				startMouseY = ev.Window.Y
				off := st.NodeOffsets.Peek()[n.ID]
				origDX = off.DX
				origDY = off.DY
			}
		case ui.PointerMove:
			if dragging {
				dxPx := ev.Window.X - startMouseX
				dyPx := ev.Window.Y - startMouseY
				if math.Abs(float64(dxPx)) > 3 || math.Abs(float64(dyPx)) > 3 {
					dragMoved = true
				}
				if dragMoved {
					scale := max(0.35, float32(st.ZoomPercent.Peek())/100.0)
					cur := st.NodeOffsets.Peek()
					next := make(map[string]topoPoint, len(cur)+1)
					for k, v := range cur {
						next[k] = v
					}
					next[n.ID] = topoPoint{
						DX: origDX + dxPx/scale,
						DY: origDY + dyPx/scale,
					}
					st.NodeOffsets.Set(next)
				}
			}
		case ui.PointerRelease, ui.PointerCancel:
			if dragging && !dragMoved && ev.Kind == ui.PointerRelease && ev.Button == 0 {
				st.SelectedNodeID.Set(n.ID)
			}
			dragging = false
		}
	}).ContextMenu(func(m *ui.Menu) {
		m.Item(app.TP("rtopo.ctx_inspect")).OnClick(func() {
			st.SelectedNodeID.Set(n.ID)
		})
		if n.Collapsible {
			lbl := app.TP("rtopo.ctx_collapse")
			if n.Collapsed {
				lbl = app.TP("rtopo.ctx_expand")
			}
			m.Item(lbl).OnClick(func() {
				cur := st.CollapsedIDs.Peek()
				next := make(map[string]bool, len(cur)+1)
				for k, v := range cur {
					next[k] = v
				}
				if next[n.ID] {
					delete(next, n.ID)
				} else {
					next[n.ID] = true
				}
				st.CollapsedIDs.Set(next)
				st.bump()
			})
		}
		if n.Address != "" {
			m.Separator()
			m.Item(app.TP("rtopo.ctx_copy_addr")).OnClick(func() {
				app.CopyTextToClipboard(n.Address)
			})
		}
		if off, moved := st.NodeOffsets.Peek()[n.ID]; moved && (off.DX != 0 || off.DY != 0) {
			m.Separator()
			m.Item(app.TP("rtopo.ctx_reset_pos")).OnClick(func() {
				cur := st.NodeOffsets.Peek()
				next := make(map[string]topoPoint, len(cur))
				for k, v := range cur {
					if k != n.ID {
						next[k] = v
					}
				}
				st.NodeOffsets.Set(next)
			})
		}
	}).Style(
		s.Position(s.Absolute),
		s.Cursor(s.CursorGrab),
		s.Dynamic(func() s.Attr {
			scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
			panX := st.PanX.Get()
			panY := st.PanY.Get()
			off := st.NodeOffsets.Get()[n.ID]
			selected := st.SelectedNodeID.Get() == n.ID

			bg := s.Palette.Surface
			borderCol := accent.Alpha(0.55)
			borderW := float32(1.2)
			if n.Kind == TopoNodeLocalHost {
				bg = accent.Alpha(0.10)
				borderCol = accent.Alpha(0.85)
				borderW = 1.5
			} else if isListener {
				bg = s.Hex("#f59e0b").Alpha(0.08)
				borderCol = s.Hex("#fbbf24").Alpha(0.80)
			} else if n.Column == 3 && n.Status != TopoStatusOnline {
				borderCol = s.Palette.BorderStrong
			}
			if selected {
				bg = accent.Alpha(0.16)
				borderCol = accent
				borderW = 2.0
			}

			x := (n.X+off.DX)*scale + panX
			y := (n.Y+off.DY)*scale + panY
			w := n.W * scale
			h := n.H * scale
			return s.Of(
				s.Left(x), s.Top(y), s.Width(w), s.Height(h),
				s.Radius(cardRadius*scale),
				s.Background(bg),
				s.BorderWidth(max(0.75, borderW*scale)),
				s.BorderColor(borderCol),
				s.Shadow(s.BoxShadow{Y: 4 * scale, Blur: 12 * scale, Color: s.RGBA(0, 0, 0, 0.28)}),
			)
		}),
	).Children(func() {
		if hasLeftStripe {
			ui.Box().Style(
				s.Position(s.Absolute), s.Left(0), s.Background(accent),
				s.Dynamic(func() s.Attr {
					scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
					return s.Of(
						s.Top(5*scale), s.Bottom(5*scale),
						s.Width(max(2.0, 4.0*scale)), s.Radius(2.0*scale),
					)
				}),
			)
		}

		alignItems := s.Start
		padLeft := float32(11)
		if centered {
			alignItems = s.Center
			padLeft = 10
		} else if hasLeftStripe {
			padLeft = 13
		}
		padRight := float32(11)
		if n.Collapsible {
			padRight = 16
		}

		ui.Column().Style(
			s.Width(s.Fill), s.Height(s.Fill),
			s.Align(alignItems), s.Justify(s.Center), s.Overflow(s.Clip),
			s.Dynamic(func() s.Attr {
				scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
				return s.Of(
					s.Padding(5.0*scale, padRight*scale, 5.0*scale, padLeft*scale),
					s.Gap(1.8*scale),
				)
			}),
		).Children(func() {
			titleCol := s.Palette.Text
			if isListener {
				titleCol = s.Hex("#fbbf24")
			}

			ui.Dynamic(func() {
				scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
				showBadge := false
				var badgeInfo geoip.Info
				if app.ShowGeoIPBadgesReactive() {
					if info, ok := app.LookupGeoIPFirstReactive(n.Address, n.Subtitle, n.Title); ok {
						if (!isListener && n.Kind != TopoNodeLocalHost) || !info.IsPrivate {
							showBadge = true
							badgeInfo = info
						}
					}
				}

				rowJustify := s.Start
				if showBadge && !centered {
					rowJustify = s.SpaceBetween
				} else if centered {
					rowJustify = s.Center
				}

				ui.Row().Style(
					s.Width(s.Fill), s.Align(s.Center), s.Justify(rowJustify),
					s.Gap(4.0*scale), s.Overflow(s.Clip), s.MinWidth(0),
				).Children(func() {
					tAttrs := []s.Attr{
						s.Font("monospace"),
						s.FontWeight(s.Semibold),
						s.TextColor(titleCol),
						s.FontSize(11.4 * scale),
						s.SingleLine(true),
						s.Shrink(1),
						s.MinWidth(0),
					}
					if centered && !showBadge {
						tAttrs = append(tAttrs, s.Width(s.Fill), s.TextAlign(s.Center))
					}
					ui.Text(n.Title).Style(tAttrs...)
					if showBadge {
						renderGeoIPBadgePill(badgeInfo, scale)
					}
				})
			})

			subLine := cleanFabricNodeSubtitle(n.Address)
			if subLine == "" {
				subLine = cleanFabricNodeSubtitle(n.Subtitle)
			}
			if subLine != "" {
				subCol := s.Palette.TextMuted
				if n.Kind == TopoNodeLocalHost {
					subCol = accent
				}
				subAttrs := []s.Attr{
					s.Font("monospace"),
					s.TextColor(subCol),
					s.SingleLine(true),
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.FontSize(9.6 * scale)
					}),
				}
				if centered {
					subAttrs = append(subAttrs, s.TextAlign(s.Center))
				}
				ui.Text(subLine).Style(subAttrs...)
			}

			meta := strings.TrimSpace(n.ScopeLabel)
			if n.LatencyText != "" {
				if meta != "" {
					meta += " · "
				}
				meta += n.LatencyText
			} else if n.TrafficText != "" && meta == "" {
				meta = n.TrafficText
			}
			if meta != "" && !isListener {
				metaAttrs := []s.Attr{
					s.TextColor(s.Palette.TextMuted),
					s.SingleLine(true),
					s.Width(s.Fill),
					s.MinWidth(0),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.FontSize(8.8 * scale)
					}),
				}
				if centered {
					metaAttrs = append(metaAttrs, s.TextAlign(s.Center))
				}
				ui.Text(meta).Style(metaAttrs...)
			}
		})

		if n.Collapsible {
			handleLabel := "-"
			handleBaseW := float32(18)
			handleBg := s.Palette.Surface
			handleText := s.Palette.Text
			if n.Collapsed {
				handleBg = s.Palette.Accent
				handleText = s.Hex("#ffffff")
				if n.HiddenChildren > 0 {
					handleLabel = fmt.Sprintf("+%d", n.HiddenChildren)
					handleBaseW = 26
				} else {
					handleLabel = "+"
				}
			}
			ui.Box().OnPointer(func(ev ui.PointerEvent) {
				if ev.Kind == ui.PointerRelease && ev.Button == 0 {
					cur := st.CollapsedIDs.Peek()
					next := make(map[string]bool, len(cur)+1)
					for k, v := range cur {
						next[k] = v
					}
					if next[n.ID] {
						delete(next, n.ID)
					} else {
						next[n.ID] = true
					}
					st.CollapsedIDs.Set(next)
					st.bump()
				}
			}).Style(
				s.Position(s.Absolute),
				s.Background(handleBg),
				s.BorderColor(accent.Alpha(0.8)),
				s.Align(s.Center), s.Justify(s.Center),
				s.Cursor(s.CursorPointer),
				s.Dynamic(func() s.Attr {
					scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
					hw := handleBaseW * scale
					hh := float32(18) * scale
					return s.Of(
						s.Right(-hw*0.5),
						s.Top((n.H*scale-hh)*0.5),
						s.Width(hw),
						s.Height(hh),
						s.Radius(hh*0.5),
						s.BorderWidth(max(0.7, 1.0*scale)),
					)
				}),
			).Children(func() {
				ui.Text(handleLabel).Style(
					s.FontWeight(s.Bold), s.TextColor(handleText), s.SingleLine(true),
					s.Dynamic(func() s.Attr {
						scale := max(0.35, min(1.80, float32(st.ZoomPercent.Get())/100.0))
						return s.FontSize(9.2 * scale)
					}),
				)
			})
		}
	})
}

func renderFabricTopoFloatingStats(app *AppState, graph TopologyGraph) {
	activeEdges := 0
	for _, e := range graph.Edges {
		if e.Active {
			activeEdges++
		}
	}
	ui.Row().Style(
		s.Position(s.Absolute), s.Left(10), s.Top(8), s.MaxWidth(s.Percent(96)),
		s.Height(26), s.Padding(0, 8), s.Radius(6),
		s.Align(s.Center), s.Gap(6), s.Overflow(s.Clip),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.28)}),
	).Children(func() {
		statItem := func(label string, val int) {
			ui.Row().Style(s.Align(s.Center), s.Gap(3)).Children(func() {
				ui.Text(label).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
				ui.Text(strconv.Itoa(val)).Style(s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.NoWrap(true))
			})
		}
		statItem("WireGuard", graph.Counts[TopoScopeWireGuard])
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))
		statItem(app.TP("topo.scope_bastion"), graph.Counts[TopoScopeBastion])
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))
		statItem(app.TP("topo.scope_relay"), graph.Counts[TopoScopeRelay])
		ui.Text("|").Style(s.FontSize(10), s.TextColor(s.Palette.BorderStrong))
		ui.Row().Style(s.Align(s.Center), s.Gap(5)).Children(func() {
			dotCol := s.Palette.TextMuted
			if activeEdges > 0 {
				dotCol = s.Hex("#34d399")
			}
			ui.Box().Style(s.Width(6), s.Height(6), s.Radius(3), s.Background(dotCol))
			ui.Text(fmt.Sprintf(app.T("topo.nodes_count"), len(graph.Nodes), len(graph.Edges))).
				Style(s.FontSize(10.5), s.FontWeight(s.Medium), s.TextColor(s.Palette.Text), s.NoWrap(true))
		})
	})
}

func renderFabricTopoFloatingLegend(app *AppState) {
	ui.Row().Style(
		s.Position(s.Absolute), s.Right(10), s.Top(8),
		s.Height(24), s.Padding(0, 10), s.Radius(6),
		s.Align(s.Center), s.Gap(10),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.24)}),
	).Children(func() {
		item := func(col s.Color, label string) {
			ui.Row().Style(s.Align(s.Center), s.Gap(4)).Children(func() {
				ui.Box().Style(s.Width(10), s.Height(2), s.Radius(1), s.Background(col))
				ui.Text(label).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted), s.NoWrap(true))
			})
		}
		item(s.Hex("#22d3ee"), "WireGuard")
		item(s.Hex("#60a5fa"), app.TP("topo.scope_bastion"))
		item(s.Hex("#a78bfa"), app.TP("topo.scope_relay"))
		item(s.Hex("#64748b"), app.TP("topo.legend_saved"))
	})
}

func renderFabricTopoFloatingZoom(app *AppState, st *TopologyUIState, graph TopologyGraph) {
	ui.Row().Style(
		s.Position(s.Absolute), s.Left(10), s.Bottom(10),
		s.Height(28), s.Padding(0, 8), s.Radius(6),
		s.Align(s.Center), s.Gap(6),
		s.Background(s.Palette.Surface.Alpha(0.94)),
		s.BorderWidth(1), s.BorderColor(s.Palette.BorderStrong),
		s.Shadow(s.BoxShadow{Y: 2, Blur: 8, Color: s.RGBA(0, 0, 0, 0.28)}),
	).Children(func() {
		SecondaryButtonSM("-", func() {
			st.ZoomCanvasAt(-10, st.viewportW*0.5, st.viewportH*0.5)
		})
		ui.Text(func() string {
			return fmt.Sprintf("%d%%", st.ZoomPercent.Get())
		}).Style(
			s.Width(38), s.FontSize(10.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text),
			s.NoWrap(true),
		)
		SecondaryButtonSM("+", func() {
			st.ZoomCanvasAt(10, st.viewportW*0.5, st.viewportH*0.5)
		})
		ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
		SecondaryButtonSM(app.T("rtopo.fit_canvas"), func() {
			st.FitToGraph(graph, st.SelectedNodeID.Peek() != "")
		})
		SecondaryButtonSM(app.T("rtopo.reset_layout"), func() {
			st.NodeOffsets.Set(map[string]topoPoint{})
			st.CollapsedIDs.Set(map[string]bool{})
			st.SearchQuery.Set("")
			st.FitToGraph(graph, st.SelectedNodeID.Peek() != "")
			st.bump()
		})
		ui.Box().Style(s.Width(1), s.Height(14), s.Background(s.Palette.Border))
		ui.Text(app.T("rtopo.pan_hint")).Style(
			s.FontSize(9.5), s.TextColor(s.Palette.TextMuted), s.NoWrap(true),
		)
	})
}

func renderTopologyEmptyState(app *AppState, _ *TopologyUIState) {
	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Align(s.Center), s.Justify(s.Center),
		s.Gap(10), s.Padding(28),
	).Children(func() {
		ui.Text(app.T("topo.empty_title")).Style(s.FontSize(14), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
		ui.Text(app.T("topo.empty_hint")).Style(s.FontSize(11.5), s.TextColor(s.Palette.TextMuted))
		ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			SecondaryButtonSM(app.T("topo.empty_btn_wg"), func() {
				WireGuardState(app).StudioOpen.Set(true)
			})
			SecondaryButtonSM(app.T("topo.empty_btn_chain"), func() {
				if app.RelayDraft != nil && app.RelayDraft.StudioTab != nil {
					app.RelayDraft.StudioTab.Set("chain")
				}
				if app.RelayDialogOpen != nil {
					app.RelayDialogOpen.Set(true)
				}
			})
			SecondaryButtonSM(app.T("topo.empty_btn_relay"), func() {
				app.OpenMyDeskRelayManagerModal()
			})
		})
	})
}

func renderFabricTopoInspector(app *AppState, st *TopologyUIState, graph TopologyGraph, node *TopologyNode) {
	accent := fabricNodeAccentColor(*node)
	ui.Column().Style(
		s.Width(268), s.Shrink(0), s.Height(s.Fill), s.MinHeight(0), s.Overflow(s.Clip),
		s.Background(s.Palette.Surface),
		s.BorderWidth(0, 0, 0, 1), s.BorderColor(s.Palette.Border),
	).Children(func() {
		// Inspector Header (identical 40px geometry & badge style to Host & NICs Inspector)
		ui.Row().Style(
			s.Width(s.Fill), s.Height(40), s.Shrink(0), s.Padding(0, 14),
			s.Align(s.Center), s.Justify(s.SpaceBetween),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			badge := node.Badge
			if badge == "" {
				badge = "NODE"
			}
			ui.Row().Style(s.Align(s.Center), s.Gap(8), s.MinWidth(0)).Children(func() {
				ui.Box().Style(
					s.Height(18), s.Padding(0, 6), s.Radius(4), s.Shrink(0),
					s.Background(accent.Alpha(0.18)),
					s.Align(s.Center), s.Justify(s.Center),
				).Children(func() {
					ui.Text(badge).Style(s.FontSize(9.5), s.FontWeight(s.Semibold), s.TextColor(accent), s.NoWrap(true))
				})
				ui.Text(app.T("topo.inspector_title")).Style(s.FontSize(12), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text), s.NoWrap(true))
			})
			GhostIconButton(IconClose, app.TP("topo.act_close"), false, func() {
				st.SelectedNodeID.Set("")
			})
		})

		ui.ScrollView().KeepScrollbars(true).Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Column().Style(s.Gap(10), s.Width(s.Fill), s.Padding(12, 14)).Children(func() {
				kv := func(label, val string) {
					if strings.TrimSpace(val) == "" {
						return
					}
					ui.Column().Style(s.Gap(2), s.Width(s.Fill)).Children(func() {
						ui.Text(label).Style(s.FontSize(10), s.TextColor(s.Palette.TextMuted))
						ui.Text(val).Style(s.Font("monospace"), s.FontSize(11), s.TextColor(s.Palette.Text))
					})
				}
				ui.Text(node.Title).Style(s.Font("monospace"), s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				kv(app.T("topo.field_type"), topologyNodeKindLabel(app, node.Kind))
				kv(app.T("topo.field_status"), topologyStatusLabel(app, node.Status))
				kv(app.T("topo.field_addr"), node.Address)
				ui.Dynamic(func() {
					loc := app.Locale.Get()
					if info, ok := app.LookupGeoIPFirstReactive(node.Address, node.Subtitle, node.Title); ok {
						kv(app.T("geoip.field_region"), info.FullLabel(loc))
					}
				})
				kv(app.T("topo.field_scope"), node.ScopeLabel)
				kv(app.T("topo.field_latency"), node.LatencyText)
				kv(app.T("topo.field_traffic"), node.TrafficText)

				var ups, downs int
				for _, e := range graph.Edges {
					if e.ToID == node.ID {
						ups++
					}
					if e.FromID == node.ID {
						downs++
					}
				}
				if ups > 0 || downs > 0 {
					kv(app.T("topo.field_path"), fmt.Sprintf("%d in -> %d out", ups, downs))
				}

				ui.Column().Style(s.Gap(6), s.Padding(6, 0, 0, 0), s.Width(s.Fill)).Children(func() {
					switch node.Kind {
					case TopoNodeWGServer:
						btnText := app.T("topo.act_start")
						if node.Running {
							btnText = app.T("topo.act_stop")
						}
						ui.PrimaryButton(btnText).Style(s.Width(s.Fill)).OnClick(func() {
							WireGuardState(app).toggleServer()
							st.bump()
						})
						SecondaryButton(app.T("topo.act_open_wg"), func() {
							WireGuardState(app).StudioOpen.Set(true)
						}).Style(s.Width(s.Fill))
					case TopoNodeWGClient:
						btnText := app.T("topo.act_connect")
						if node.Running {
							btnText = app.T("topo.act_disconnect")
						}
						ui.PrimaryButton(btnText).Style(s.Width(s.Fill)).OnClick(func() {
							refID := node.RefID
							running := node.Running
							app.SafeGo("topo.wg_client_toggle", func(ctx context.Context) {
								mgr := wireguard.DefaultManager
								if mgr == nil {
									return
								}
								if running {
									_ = mgr.StopProfile(refID)
								} else {
									_, _ = mgr.EnsureStarted(ctx, refID)
								}
								app.PostUI(func() {
									st.bump()
								})
							})
						})
						SecondaryButton(app.T("topo.act_new_wg_jump"), func() {
							refID := node.RefID
							app.OpenNewConnectionDialog()
							if d := app.DraftState; d != nil {
								d.SetWireGuardRoute(refID)
							}
						}).Style(s.Width(s.Fill))
						SecondaryButton(app.T("topo.act_open_wg"), func() {
							WireGuardState(app).StudioOpen.Set(true)
						}).Style(s.Width(s.Fill))
					case TopoNodeMyDeskRelay, TopoNodeMyDeskHost:
						ui.PrimaryButton(app.T("topo.act_open_relay")).Style(s.Width(s.Fill)).OnClick(func() {
							app.OpenMyDeskRelayManagerModal()
						})
						SecondaryButton(app.T("topo.act_probe_relay"), func() {
							app.ProbeAllMyDeskRelayServersAsync()
						}).Style(s.Width(s.Fill))
					case TopoNodeChainHop, TopoNodeRelayRule, TopoNodeSSHJump, TopoNodeLocalListen:
						ui.PrimaryButton(app.T("topo.act_open_tunnels")).Style(s.Width(s.Fill)).OnClick(func() {
							if app.RelayDraft != nil && app.RelayDraft.StudioTab != nil {
								app.RelayDraft.StudioTab.Set("chain")
							}
							if app.RelayDialogOpen != nil {
								app.RelayDialogOpen.Set(true)
							}
						})
					case TopoNodeSession:
						if strings.TrimSpace(node.RefID) != "" {
							ui.PrimaryButton(app.T("topo.act_connect_bm")).Style(s.Width(s.Fill)).OnClick(func() {
								app.SetActiveTab(node.RefID)
							})
						}
					case TopoNodeBookmark:
						ui.PrimaryButton(app.T("topo.act_connect_bm")).Style(s.Width(s.Fill)).OnClick(func() {
							if app.Bookmarks == nil {
								return
							}
							for _, bm := range app.Bookmarks.Peek() {
								if bm.ID == node.RefID {
									app.OpenBookmark(bm)
									return
								}
							}
						})
					}
				})
			})
		})
	})
}
