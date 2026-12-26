// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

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
	"net/url"
	"strings"
	"sync"
	"time"

	s "github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"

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
	SelectedNodeID *ui.Signal[string]
	Revision       *ui.Signal[int]
	ModalOpen      *ui.Signal[bool]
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
		ZoomPercent:    ui.NewSignal(100),
		SelectedNodeID: ui.NewSignal(""),
		Revision:       ui.NewSignal(0),
		ModalOpen:      ui.NewSignal(false),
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

// OpenNetworkTopology opens or reuses a single unified Network Topology tab and switches its focus scope.
func (a *AppState) OpenNetworkTopology(focusScope string) *TabSession {
	if a == nil {
		return nil
	}
	scope := normalizeTopologyScope(focusScope)
	st := TopologyState(a)
	st.FocusScope.Set(scope)
	st.bump()

	tabs := a.Tabs.Peek()
	for _, tab := range tabs {
		if tab != nil && tab.Kind == TabKindTopology {
			a.ActiveTabID.Set(tab.ID)
			return tab
		}
	}

	return a.insertTopologyTab(scope)
}

func (a *AppState) insertTopologyTab(scope string) *TabSession {
	tab := newTopologyTabSession(a)
	cur := a.Tabs.Peek()
	next := make([]*TabSession, len(cur)+1)
	copy(next, cur)
	next[len(cur)] = tab
	a.Tabs.Set(next)
	a.ActiveTabID.Set(tab.ID)
	st := TopologyState(a)
	st.FocusScope.Set(normalizeTopologyScope(scope))
	st.bump()
	return tab
}

func newTopologyTabSession(a *AppState) *TabSession {
	app := a
	return &TabSession{
		App:               a,
		ID:                fmt.Sprintf("topology-%d", time.Now().UnixNano()),
		Kind:              TabKindTopology,
		Title:             ui.NewSignal(app.T("topo.tab_title")),
		Subtitle:          ui.NewSignal(app.T("topo.subtitle")),
		BadgeHex:          "#74c7ec",
		BadgeColor:        ui.NewSignal("#74c7ec"),
		Pinned:            ui.NewSignal(false),
		CustomTitleLocked: ui.NewSignal(false),
		SessionRev:        ui.NewSignal(uint64(1)),
		Disconnected:      ui.NewSignal(false),
		Connecting:        ui.NewSignal(false),
		DisconnectReason:  ui.NewSignal(""),
		DisconnectedAt:    ui.NewSignal(""),
		Mode:              ui.NewSignal("visual"),
		SplitPercent:      ui.NewSignal(float32(0.5)),
		SyncChannel:       ui.NewSignal(0),
		StateText:         ui.NewSignal("topology"),
		StatsText:         ui.NewSignal(""),
	}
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

	const (
		colW    float32 = 200
		colGap  float32 = 64
		nodeH   float32 = 66
		nodeGap float32 = 16
		padX    float32 = 24
		padY    float32 = 44
	)
	var colCounts [4]int
	for i := range filteredNodes {
		c := filteredNodes[i].Column
		if c < 0 {
			c = 0
		} else if c > 3 {
			c = 3
		}
		row := colCounts[c]
		colCounts[c]++
		filteredNodes[i].X = padX + float32(c)*(colW+colGap)
		filteredNodes[i].Y = padY + float32(row)*(nodeH+nodeGap)
		filteredNodes[i].W = colW
		filteredNodes[i].H = nodeH
	}
	maxRows := 1
	for _, cnt := range colCounts {
		if cnt > maxRows {
			maxRows = cnt
		}
	}
	canvasW := padX*2 + 4*colW + 3*colGap
	canvasH := padY + float32(maxRows)*(nodeH+nodeGap) + 32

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

// RenderNetworkTopologyTab renders the unified topology studio as a first-class workspace tab.
func RenderNetworkTopologyTab(app *AppState, _ *TabSession) {
	RenderNetworkTopologyModalOrPane(app)
}

// RenderNetworkTopologyModalOrPane renders the reusable Unified Network Topology Studio UI.
func RenderNetworkTopologyModalOrPane(app *AppState) {
	if app == nil {
		return
	}
	st := TopologyState(app)
	_ = st.Revision.Get()
	scope := st.FocusScope.Get()
	showSaved := st.ShowSaved.Get()
	query := st.SearchQuery.Get()
	zoom := st.ZoomPercent.Get()
	if zoom < 60 {
		zoom = 60
	} else if zoom > 160 {
		zoom = 160
	}
	selectedID := st.SelectedNodeID.Get()

	graph := BuildUnifiedTopologyGraphFiltered(app, scope, showSaved, query)
	scale := float32(zoom) / 100.0

	var selectedNode *TopologyNode
	for i := range graph.Nodes {
		if graph.Nodes[i].ID == selectedID {
			selectedNode = &graph.Nodes[i]
			break
		}
	}

	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Background(s.Hex("#181825")),
		s.Padding(12), s.Gap(10),
	).Children(func() {
		ui.Row().Style(
			s.Width(s.Fill), s.Align(s.Center), s.Gap(8), s.Wrap(true),
		).Children(func() {
			ui.Text(app.T("topo.title")).Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(s.Hex("#cdd6f4")))
			ui.Text(fmt.Sprintf(app.T("topo.nodes_count"), len(graph.Nodes), len(graph.Edges))).
				Style(s.FontSize(11), s.TextColor(s.Hex("#9399b2")))

			scopePill := func(key, label string) {
				active := scope == key
				bg := s.Hex("#313244")
				fg := s.Hex("#cdd6f4")
				if active {
					bg = s.Hex("#89b4fa")
					fg = s.Hex("#11111b")
				}
				txt := fmt.Sprintf("%s (%d)", label, graph.Counts[key])
				ui.Button(txt).Style(
					s.Background(bg), s.TextColor(fg), s.Radius(12),
					s.Padding(4, 10), s.FontSize(11),
				).OnClick(func() {
					st.FocusScope.Set(key)
					st.bump()
				})
			}
			scopePill(TopoScopeAll, app.T("topo.scope_all"))
			scopePill(TopoScopeWireGuard, app.T("topo.scope_wireguard"))
			scopePill(TopoScopeBastion, app.T("topo.scope_bastion"))
			scopePill(TopoScopeRelay, app.T("topo.scope_relay"))

			toggleLabel := app.T("topo.filter_active")
			if showSaved {
				toggleLabel = app.T("topo.filter_saved")
			}
			ui.Button(toggleLabel).Style(
				s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
				s.Radius(6), s.Padding(4, 8), s.FontSize(11),
			).OnClick(func() {
				st.ShowSaved.Set(!showSaved)
				st.bump()
			})

			ui.TextInput(st.SearchQuery).Placeholder(app.T("topo.search_ph")).Style(
				s.Width(210), s.FontSize(11), s.Padding(4, 8),
				s.Background(s.Hex("#1e1e2e")), s.TextColor(s.Hex("#cdd6f4")),
				s.BorderWidth(1), s.BorderColor(s.Hex("#45475a")), s.Radius(6),
			)

			ui.Button("-").Style(s.Padding(4, 7), s.FontSize(11), s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")), s.Radius(6)).
				OnClick(func() {
					if z := zoom - 15; z >= 60 {
						st.ZoomPercent.Set(z)
					}
				})
			ui.Text(fmt.Sprintf("%d%%", zoom)).Style(s.FontSize(11), s.TextColor(s.Hex("#bac2de")))
			ui.Button("+").Style(s.Padding(4, 7), s.FontSize(11), s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")), s.Radius(6)).
				OnClick(func() {
					if z := zoom + 15; z <= 160 {
						st.ZoomPercent.Set(z)
					}
				})

			ui.Button(app.T("topo.refresh")).Style(
				s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#a6e3a1")),
				s.Radius(6), s.Padding(4, 10), s.FontSize(11),
			).OnClick(func() {
				st.bump()
			})
		})

		ui.Row().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Gap(10)).Children(func() {
			ui.Column().Style(
				s.Grow(1), s.Height(s.Fill), s.MinWidth(0),
				s.Background(s.Hex("#11111b")),
				s.BorderWidth(1), s.BorderColor(s.Hex("#313244")),
				s.Radius(8), s.Overflow(s.Scroll),
			).Children(func() {
				if len(graph.Nodes) <= 1 && scope != TopoScopeAll {
					renderTopologyEmptyState(app, st)
					return
				}

				cw := graph.CanvasW * scale
				ch := graph.CanvasH * scale
				nodeByID := make(map[string]TopologyNode, len(graph.Nodes))
				for _, n := range graph.Nodes {
					nodeByID[n.ID] = n
				}

				ui.Box().Style(s.Width(cw), s.Height(ch), s.Position(s.Relative)).Draw(func(p *ui.Painter, r ui.Rect) {
					step := float32(28) * scale
					if step < 14 {
						step = 14
					}
					for gx := r.X + step; gx < r.X+r.W; gx += step {
						for gy := r.Y + step; gy < r.Y+r.H; gy += step {
							p.Fill(ui.Rect{X: gx, Y: gy, W: 1.5, H: 1.5}, s.Hex("#313244"), 1)
						}
					}
					for _, e := range graph.Edges {
						fromN, ok1 := nodeByID[e.FromID]
						toN, ok2 := nodeByID[e.ToID]
						if !ok1 || !ok2 {
							continue
						}
						x1 := r.X + (fromN.X+fromN.W)*scale
						y1 := r.Y + (fromN.Y+fromN.H*0.5)*scale
						x2 := r.X + toN.X*scale
						y2 := r.Y + (toN.Y+toN.H*0.5)*scale
						cx := (x1 + x2) * 0.5
						edgeColor := s.Hex("#585b70")
						width := float32(1.4)
						if e.Active {
							edgeColor = s.Hex("#a6e3a1")
							width = 2.1
						}
						var path ui.Path
						path.MoveTo(x1, y1)
						path.CubeTo(cx, y1, cx, y2, x2, y2)
						if !e.Active {
							path.Dash(0, 6*scale, 4*scale)
						}
						p.StrokePath(&path, width, edgeColor)

						var arrow ui.Path
						ah := float32(5) * scale
						arrow.MoveTo(x2, y2)
						arrow.LineTo(x2-ah*1.5, y2-ah)
						arrow.LineTo(x2-ah*1.5, y2+ah)
						arrow.Close()
						p.FillPath(&arrow, edgeColor)
					}
				}).Children(func() {
					colTitles := [4]string{
						app.T("topo.col0_title"),
						app.T("topo.col1_title"),
						app.T("topo.col2_title"),
						app.T("topo.col3_title"),
					}
					for ci, ct := range colTitles {
						hx := (24 + float32(ci)*(200+64)) * scale
						ui.Text(ct).Style(
							s.Position(s.Absolute),
							s.Left(hx), s.Top(12*scale),
							s.Width(200*scale),
							s.FontSize(10.5*scale), s.FontWeight(s.Bold),
							s.TextColor(s.Hex("#89b4fa")),
						)
					}

					for _, n := range graph.Nodes {
						node := n
						isSel := node.ID == selectedID
						borderCol := s.Hex("#45475a")
						if isSel {
							borderCol = s.Hex("#89b4fa")
						} else if node.Status == TopoStatusOnline {
							borderCol = s.Hex("#a6e3a1")
						}
						dotCol := topologyStatusColor(node.Status)

						ui.Column().Style(
							s.Position(s.Absolute),
							s.Left(node.X*scale), s.Top(node.Y*scale),
							s.Width(node.W*scale), s.Height(node.H*scale),
							s.Background(s.Hex("#1e1e2e")),
							s.BorderWidth(1.2), s.BorderColor(borderCol),
							s.Radius(8*scale),
							s.Padding(6*scale, 9*scale),
							s.Gap(2*scale),
							s.Cursor(s.CursorPointer),
						).OnClick(func() {
							st.SelectedNodeID.Set(node.ID)
						}).Children(func() {
							ui.Row().Style(s.Align(s.Center), s.Gap(5*scale)).Children(func() {
								ui.Box().Style(s.Width(7*scale), s.Height(7*scale), s.Radius(4*scale), s.Background(dotCol))
								ui.Text(node.Title).Style(
									s.FontSize(11*scale), s.FontWeight(s.Bold),
									s.TextColor(s.Hex("#cdd6f4")),
									s.SingleLine(true), s.Grow(1), s.MinWidth(0),
								)
								if node.Badge != "" {
									ui.Text(node.Badge).Style(
										s.FontSize(9*scale),
										s.TextColor(s.Hex("#11111b")),
										s.Background(dotCol),
										s.Radius(4*scale),
										s.Padding(1*scale, 4*scale),
									)
								}
							})
							if node.Address != "" {
								ui.Text(node.Address).Style(s.FontSize(9.5*scale), s.TextColor(s.Hex("#9399b2")), s.SingleLine(true))
							}
							if node.LatencyText != "" || node.ScopeLabel != "" {
								meta := node.ScopeLabel
								if node.LatencyText != "" {
									if meta != "" {
										meta += " · "
									}
									meta += node.LatencyText
								}
								ui.Text(meta).Style(s.FontSize(9*scale), s.TextColor(s.Hex("#a6adc8")), s.SingleLine(true))
							}
						})
					}
				})
			})

			renderTopologyInspector(app, st, graph, selectedNode)
		})
	})
}

func renderTopologyEmptyState(app *AppState, st *TopologyUIState) {
	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Align(s.Center), s.Justify(s.Center),
		s.Gap(10), s.Padding(28),
	).Children(func() {
		ui.Text(app.T("topo.empty_title")).Style(s.FontSize(14), s.FontWeight(s.Bold), s.TextColor(s.Hex("#cdd6f4")))
		ui.Text(app.T("topo.empty_hint")).Style(s.FontSize(11.5), s.TextColor(s.Hex("#9399b2")))
		ui.Row().Style(s.Gap(8), s.Wrap(true)).Children(func() {
			ui.Button(app.T("topo.empty_btn_wg")).Style(
				s.Background(s.Hex("#89b4fa")), s.TextColor(s.Hex("#11111b")),
				s.Radius(6), s.Padding(6, 12), s.FontSize(11.5),
			).OnClick(func() {
				WireGuardState(app).StudioOpen.Set(true)
			})
			ui.Button(app.T("topo.empty_btn_chain")).Style(
				s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
				s.Radius(6), s.Padding(6, 12), s.FontSize(11.5),
			).OnClick(func() {
				if app.RelayDraft != nil && app.RelayDraft.StudioTab != nil {
					app.RelayDraft.StudioTab.Set("chain")
				}
				if app.RelayDialogOpen != nil {
					app.RelayDialogOpen.Set(true)
				}
			})
			ui.Button(app.T("topo.empty_btn_relay")).Style(
				s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
				s.Radius(6), s.Padding(6, 12), s.FontSize(11.5),
			).OnClick(func() {
				app.OpenMyDeskRelayManagerModal()
			})
		})
	})
}

func renderTopologyInspector(app *AppState, st *TopologyUIState, graph TopologyGraph, node *TopologyNode) {
	ui.Column().Style(
		s.Width(280), s.Height(s.Fill),
		s.Background(s.Hex("#1e1e2e")),
		s.BorderWidth(1), s.BorderColor(s.Hex("#313244")),
		s.Radius(8), s.Padding(12), s.Gap(8), s.Overflow(s.Scroll),
	).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween)).Children(func() {
			ui.Text(app.T("topo.inspector_title")).Style(s.FontSize(12.5), s.FontWeight(s.Bold), s.TextColor(s.Hex("#cdd6f4")))
			if node != nil {
				ui.Button(app.T("topo.act_close")).Style(
					s.FontSize(10), s.Padding(2, 6),
					s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#bac2de")), s.Radius(4),
				).OnClick(func() {
					st.SelectedNodeID.Set("")
				})
			}
		})

		if node == nil {
			ui.Text(app.T("topo.inspector_empty")).Style(s.FontSize(11), s.TextColor(s.Hex("#9399b2")))
			ui.Column().Style(s.Gap(4), s.Padding(12, 0, 0, 0)).Children(func() {
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Box().Style(s.Width(16), s.Height(2), s.Background(s.Hex("#a6e3a1")))
					ui.Text(app.T("topo.legend_active")).Style(s.FontSize(10.5), s.TextColor(s.Hex("#bac2de")))
				})
				ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
					ui.Box().Style(s.Width(16), s.Height(2), s.Background(s.Hex("#585b70")))
					ui.Text(app.T("topo.legend_saved")).Style(s.FontSize(10.5), s.TextColor(s.Hex("#bac2de")))
				})
			})
			return
		}

		kv := func(label, val string) {
			if strings.TrimSpace(val) == "" {
				return
			}
			ui.Column().Style(s.Gap(1)).Children(func() {
				ui.Text(label).Style(s.FontSize(9.5), s.TextColor(s.Hex("#7f849c")))
				ui.Text(val).Style(s.FontSize(11), s.TextColor(s.Hex("#cdd6f4")))
			})
		}
		ui.Text(node.Title).Style(s.FontSize(13), s.FontWeight(s.Bold), s.TextColor(s.Hex("#cdd6f4")))
		kv(app.T("topo.field_type"), string(node.Kind))
		kv(app.T("topo.field_status"), topologyStatusLabel(app, node.Status))
		kv(app.T("topo.field_addr"), node.Address)
		kv(app.T("topo.field_scope"), node.ScopeLabel)
		kv(app.T("topo.field_latency"), node.LatencyText)
		kv(app.T("topo.field_traffic"), node.TrafficText)

		var ups, downs []string
		for _, e := range graph.Edges {
			if e.ToID == node.ID {
				ups = append(ups, e.FromID)
			}
			if e.FromID == node.ID {
				downs = append(downs, e.ToID)
			}
		}
		if len(ups) > 0 || len(downs) > 0 {
			kv(app.T("topo.field_path"), fmt.Sprintf("%d in -> %d out", len(ups), len(downs)))
		}

		ui.Column().Style(s.Gap(6), s.Padding(8, 0, 0, 0)).Children(func() {
			switch node.Kind {
			case TopoNodeWGServer:
				btnText := app.T("topo.act_start")
				if node.Running {
					btnText = app.T("topo.act_stop")
				}
				ui.Button(btnText).Style(
					s.Background(s.Hex("#89b4fa")), s.TextColor(s.Hex("#11111b")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					WireGuardState(app).toggleServer()
					st.bump()
				})
				ui.Button(app.T("topo.act_open_wg")).Style(
					s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					WireGuardState(app).StudioOpen.Set(true)
				})
			case TopoNodeWGClient:
				btnText := app.T("topo.act_connect")
				if node.Running {
					btnText = app.T("topo.act_disconnect")
				}
				ui.Button(btnText).Style(
					s.Background(s.Hex("#89b4fa")), s.TextColor(s.Hex("#11111b")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					refID := node.RefID
					running := node.Running
					go func() {
						mgr := wireguard.DefaultManager
						if mgr == nil {
							return
						}
						if running {
							_ = mgr.StopProfile(refID)
						} else {
							_, _ = mgr.EnsureStarted(context.Background(), refID)
						}
						app.PostUI(func() {
							st.bump()
						})
					}()
				})
				ui.Button(app.T("topo.act_new_wg_jump")).Style(
					s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					refID := node.RefID
					app.OpenNewConnectionDialog()
					if d := app.DraftState; d != nil {
						sc := d.SelectedScheme.Peek()
						d.strSig(sc, "proxy_url").Set("wg://" + refID)
						d.ProxyMode.Set("direct")
					}
				})
				ui.Button(app.T("topo.act_open_wg")).Style(
					s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					WireGuardState(app).StudioOpen.Set(true)
				})
			case TopoNodeMyDeskRelay, TopoNodeMyDeskHost:
				ui.Button(app.T("topo.act_probe_relay")).Style(
					s.Background(s.Hex("#313244")), s.TextColor(s.Hex("#cdd6f4")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					app.ProbeAllMyDeskRelayServersAsync()
				})
				ui.Button(app.T("topo.act_open_relay")).Style(
					s.Background(s.Hex("#89b4fa")), s.TextColor(s.Hex("#11111b")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					app.OpenMyDeskRelayManagerModal()
				})
			case TopoNodeChainHop, TopoNodeRelayRule, TopoNodeSSHJump, TopoNodeLocalListen:
				ui.Button(app.T("topo.act_open_tunnels")).Style(
					s.Background(s.Hex("#89b4fa")), s.TextColor(s.Hex("#11111b")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
					if app.RelayDraft != nil && app.RelayDraft.StudioTab != nil {
						app.RelayDraft.StudioTab.Set("chain")
					}
					if app.RelayDialogOpen != nil {
						app.RelayDialogOpen.Set(true)
					}
				})
			case TopoNodeSession:
				if strings.TrimSpace(node.RefID) != "" {
					ui.Button(app.T("topo.act_connect_bm")).Style(
						s.Background(s.Hex("#a6e3a1")), s.TextColor(s.Hex("#11111b")),
						s.Radius(6), s.Padding(5, 10), s.FontSize(11),
					).OnClick(func() {
						app.SetActiveTab(node.RefID)
					})
				}
			case TopoNodeBookmark:
				ui.Button(app.T("topo.act_connect_bm")).Style(
					s.Background(s.Hex("#a6e3a1")), s.TextColor(s.Hex("#11111b")),
					s.Radius(6), s.Padding(5, 10), s.FontSize(11),
				).OnClick(func() {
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
}
