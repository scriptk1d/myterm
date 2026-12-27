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
	"sort"
	"strings"
	"sync"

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

// OpenNetworkTopology opens or focuses the single unified Main-View Network Topology tab and sets its active scope.
func (a *AppState) OpenNetworkTopology(focusScope string) *TabSession {
	if a == nil {
		return nil
	}
	scope := normalizeTopologyScope(focusScope)
	st := TopologyState(a)
	st.FocusScope.Set(scope)
	st.bump()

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

// RenderNetworkTopologyModalOrPane renders the reusable Unified Network Topology Studio UI in Main View.
func RenderNetworkTopologyModalOrPane(app *AppState) {
	if app == nil {
		return
	}
	st := TopologyState(app)

	ui.Column().Style(
		s.Width(s.Fill), s.Height(s.Fill),
		s.Background(s.Palette.Background),
		s.Padding(0), s.Gap(0), s.Overflow(s.Clip),
	).Children(func() {
		// Top Unified Header & Topology Scope Selector Bar (matches Host & NIC Topology toolbar geometry)
		ui.Row().Style(
			s.Width(s.Fill), s.MinHeight(42), s.Align(s.Center), s.Justify(s.SpaceBetween), s.Gap(8), s.Wrap(true),
			s.Padding(6, 12),
			s.Background(s.Palette.Surface),
			s.BorderWidth(0, 0, 1, 0), s.BorderColor(s.Palette.Border),
		).Children(func() {
			ui.Dynamic(func() {
				_ = app.Locale.Get()
				_ = st.Revision.Get()
				scope := st.FocusScope.Get()
				showSaved := st.ShowSaved.Get()
				query := st.SearchQuery.Get()
				graph := BuildUnifiedTopologyGraphFiltered(app, scope, showSaved, query)

				ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
					renderUnifiedTopoModeSwitcher(app, "fabric", func(mode string) {
						if mode == "host" {
							rst := RemoteTopoState(app)
							if rst.ViewMode != nil {
								rst.ViewMode.Set("host")
							}
							if cur := app.ActiveTab(); cur != nil && cur.Kind == TabKindTopology {
								legacyID := cur.ID
								app.OpenRemoteHostTopology(nil)
								app.CloseTab(legacyID)
							}
						}
					})
					ui.Box().Style(s.Width(1), s.Height(16), s.Background(s.Palette.Border), s.Shrink(0))
					ui.Text(fmt.Sprintf(app.T("topo.nodes_count"), len(graph.Nodes), len(graph.Edges))).
						Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))

					scopePill := func(key, label string) {
						active := scope == key
						txt := fmt.Sprintf("%s (%d)", label, graph.Counts[key])
						ChipButton(txt, label, active, func() {
							st.FocusScope.Set(key)
							st.bump()
						})
					}
					scopePill(TopoScopeAll, app.T("topo.scope_all"))
					scopePill(TopoScopeWireGuard, app.T("topo.scope_wireguard"))
					scopePill(TopoScopeBastion, app.T("topo.scope_bastion"))
					scopePill(TopoScopeRelay, app.T("topo.scope_relay"))
				})
			})

			ui.Row().Style(s.Align(s.Center), s.Gap(6), s.Wrap(true)).Children(func() {
				ui.Dynamic(func() {
					_ = app.Locale.Get()
					showSaved := st.ShowSaved.Get()
					toggleLabel := app.T("topo.filter_active")
					if showSaved {
						toggleLabel = app.T("topo.filter_saved")
					}
					ChipButton(toggleLabel, toggleLabel, showSaved, func() {
						st.ShowSaved.Set(!showSaved)
						st.bump()
					})
				})

				ui.TextInput(st.SearchQuery).
					Placeholder(app.TP("topo.search_ph")).
					Style(s.Width(196), s.MaxHeight(28), s.FontSize(11), s.Overflow(s.Clip))

				ui.Dynamic(func() {
					_ = app.Locale.Get()
					zoom := st.ZoomPercent.Get()
					if zoom < 60 {
						zoom = 60
					} else if zoom > 160 {
						zoom = 160
					}
					ui.Row().Style(s.Align(s.Center), s.Gap(4)).Children(func() {
						SecondaryButtonSM("-", func() {
							if z := zoom - 15; z >= 60 {
								st.ZoomPercent.Set(z)
							}
						})
						ui.Text(fmt.Sprintf("%d%%", zoom)).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
						SecondaryButtonSM("+", func() {
							if z := zoom + 15; z <= 160 {
								st.ZoomPercent.Set(z)
							}
						})
						SecondaryButtonSM(app.T("topo.refresh"), func() {
							st.bump()
						})
					})
				})
			})
		})

		// Main Interactive 4-Column DAG Canvas + Right-Side Node Inspector
		ui.Dynamic(func() {
			_ = app.Locale.Get()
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

			ui.Row().Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0), s.Gap(0)).Children(func() {
				ui.Box().Style(
					s.Grow(1), s.Height(s.Fill), s.MinWidth(0),
					s.Background(s.Palette.Background),
					s.Overflow(s.ScrollBoth),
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

					ui.Box().Style(s.Width(cw), s.Height(ch), s.Shrink(0), s.Position(s.Relative)).Draw(func(p *ui.Painter, r ui.Rect) {
						step := float32(28) * scale
						if step < 14 {
							step = 14
						}
						gridDot := s.RGBA(128, 134, 156, 0.22)
						for gx := r.X + step; gx < r.X+r.W; gx += step {
							for gy := r.Y + step; gy < r.Y+r.H; gy += step {
								p.Fill(ui.Rect{X: gx, Y: gy, W: 1.5, H: 1.5}, gridDot, 1)
							}
						}
						// Pre-compute port distribution for cross-column fan-out and fan-in edges
						// so multiple edges leaving or entering the same node separate cleanly instead of overlapping.
						outSlots := make(map[string][]int)
						inSlots := make(map[string][]int)
						for idx, e := range graph.Edges {
							fn, ok1 := nodeByID[e.FromID]
							tn, ok2 := nodeByID[e.ToID]
							if !ok1 || !ok2 {
								continue
							}
							if absF32(fn.X-tn.X) >= 10 {
								outSlots[e.FromID] = append(outSlots[e.FromID], idx)
								inSlots[e.ToID] = append(inSlots[e.ToID], idx)
							}
						}
						for k := range outSlots {
							slice := outSlots[k]
							sort.Slice(slice, func(i, j int) bool {
								return nodeByID[graph.Edges[slice[i]].ToID].Y < nodeByID[graph.Edges[slice[j]].ToID].Y
							})
						}
						for k := range inSlots {
							slice := inSlots[k]
							sort.Slice(slice, func(i, j int) bool {
								return nodeByID[graph.Edges[slice[i]].FromID].Y < nodeByID[graph.Edges[slice[j]].FromID].Y
							})
						}
						portYFrac := func(slots []int, edgeIdx int) float32 {
							n := len(slots)
							if n <= 1 {
								return 0.5
							}
							for pos, id := range slots {
								if id == edgeIdx {
									return 0.28 + 0.44*float32(pos)/float32(n-1)
								}
							}
							return 0.5
						}
						drawArrow := func(tipX, tipY, dirX, dirY float32, col s.Color) {
							ah := float32(4.6) * scale
							aw := float32(7.0) * scale
							// Perpendicular vector (-dirY, dirX)
							px, py := -dirY, dirX
							baseX := tipX - dirX*aw
							baseY := tipY - dirY*aw
							var arrow ui.Path
							arrow.MoveTo(tipX, tipY)
							arrow.LineTo(baseX+px*ah, baseY+py*ah)
							arrow.LineTo(baseX-px*ah, baseY-py*ah)
							arrow.Close()
							p.FillPath(&arrow, col)
						}
						drawPortDot := func(px, py float32, col s.Color) {
							d := float32(5.0) * scale
							p.Fill(ui.Rect{X: px - d*0.5, Y: py - d*0.5, W: d, H: d}, col, d*0.5)
						}

						for idx, e := range graph.Edges {
							fromN, ok1 := nodeByID[e.FromID]
							toN, ok2 := nodeByID[e.ToID]
							if !ok1 || !ok2 {
								continue
							}
							incident := selectedID != "" && (e.FromID == selectedID || e.ToID == selectedID)
							edgeColor := s.RGBA(148, 156, 184, 0.72)
							width := float32(1.5)
							if e.Active {
								edgeColor = s.Hex("#a6e3a1")
								width = 2.1
							}
							if selectedID != "" {
								if incident {
									width = 2.4
									if !e.Active {
										edgeColor = s.Palette.Accent
									}
								} else {
									edgeColor = edgeColor.Alpha(0.28)
								}
							}

							var path ui.Path
							if absF32(fromN.X-toN.X) < 10 {
								// Same-column vertical edge: route BottomCenter -> TopCenter (never cut through card bodies!)
								downward := toN.Y >= fromN.Y
								xMid := r.X + (fromN.X+fromN.W*0.5)*scale
								var y1, y2 float32
								if downward {
									y1 = r.Y + (fromN.Y+fromN.H)*scale
									y2 = r.Y + toN.Y*scale
								} else {
									y1 = r.Y + fromN.Y*scale
									y2 = r.Y + (toN.Y+toN.H)*scale
								}
								// Check if any intermediate card sits vertically between fromN and toN in the same column.
								blocked := false
								minY, maxY := fromN.Y, toN.Y
								if minY > maxY {
									minY, maxY = maxY, minY
								}
								for _, other := range graph.Nodes {
									if other.ID == fromN.ID || other.ID == toN.ID {
										continue
									}
									if absF32(other.X-fromN.X) < 10 && other.Y > minY && other.Y < maxY {
										blocked = true
										break
									}
								}
								if !blocked {
									path.MoveTo(xMid, y1)
									path.LineTo(xMid, y2)
									if !e.Active {
										path.Dash(0, 5*scale, 3.5*scale)
									}
									p.StrokePath(&path, width, edgeColor)
									drawPortDot(xMid, y1, edgeColor)
									if downward {
										drawArrow(xMid, y2, 0, 1, edgeColor)
									} else {
										drawArrow(xMid, y2, 0, -1, edgeColor)
									}
								} else {
									// Bypass intermediate cards cleanly along the right gutter of the column
									xEdge := r.X + (fromN.X+fromN.W)*scale
									xArc := xEdge + 26*scale
									srcY := r.Y + (fromN.Y+fromN.H*0.5)*scale
									dstY := r.Y + (toN.Y+toN.H*0.5)*scale
									path.MoveTo(xEdge, srcY)
									path.CubeTo(xArc, srcY, xArc, dstY, xEdge, dstY)
									if !e.Active {
										path.Dash(0, 6*scale, 4*scale)
									}
									p.StrokePath(&path, width, edgeColor)
									drawPortDot(xEdge, srcY, edgeColor)
									drawArrow(xEdge, dstY, -1, 0, edgeColor)
								}
							} else if toN.X >= fromN.X {
								// Forward cross-column cubic Bezier with distributed fan-out/fan-in ports
								x1 := r.X + (fromN.X+fromN.W)*scale
								y1 := r.Y + (fromN.Y+fromN.H*portYFrac(outSlots[e.FromID], idx))*scale
								x2 := r.X + toN.X*scale
								y2 := r.Y + (toN.Y+toN.H*portYFrac(inSlots[e.ToID], idx))*scale
								dx := (x2 - x1) * 0.45
								if dx < 32*scale {
									dx = 32 * scale
								}
								if dx > 140*scale {
									dx = 140 * scale
								}
								path.MoveTo(x1, y1)
								path.CubeTo(x1+dx, y1, x2-dx, y2, x2, y2)
								if !e.Active {
									path.Dash(0, 6*scale, 4*scale)
								}
								p.StrokePath(&path, width, edgeColor)
								drawPortDot(x1, y1, edgeColor)
								drawArrow(x2, y2, 1, 0, edgeColor)
							} else {
								// Backward cross-column edge (right-to-left)
								x1 := r.X + fromN.X*scale
								y1 := r.Y + (fromN.Y+fromN.H*0.5)*scale
								x2 := r.X + (toN.X+toN.W)*scale
								y2 := r.Y + (toN.Y+toN.H*0.5)*scale
								dx := (x1 - x2) * 0.45
								path.MoveTo(x1, y1)
								path.CubeTo(x1-dx, y1, x2+dx, y2, x2, y2)
								if !e.Active {
									path.Dash(0, 6*scale, 4*scale)
								}
								p.StrokePath(&path, width, edgeColor)
								drawPortDot(x1, y1, edgeColor)
								drawArrow(x2, y2, -1, 0, edgeColor)
							}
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
								s.FontSize(10.5*scale), s.FontWeight(s.Semibold),
								s.TextColor(s.Palette.Accent),
							)
						}

						for _, n := range graph.Nodes {
							node := n
							isSel := node.ID == selectedID
							dotCol := topologyStatusColor(node.Status)
							bgCol := s.Palette.Surface
							borderCol := dotCol.Alpha(0.55)
							borderW := float32(1.2)
							if node.Kind == TopoNodeLocalHost {
								bgCol = s.Palette.Accent.Alpha(0.10)
								borderCol = s.Palette.Accent.Alpha(0.85)
								borderW = 1.5
							}
							if isSel {
								borderCol = s.Palette.Accent
								borderW = 1.8
							}

							ui.Column().Style(
								s.Position(s.Absolute),
								s.Left(node.X*scale), s.Top(node.Y*scale),
								s.Width(node.W*scale), s.Height(node.H*scale),
								s.Background(bgCol),
								s.BorderWidth(borderW), s.BorderColor(borderCol),
								s.Radius(10*scale),
								s.Shadow(s.BoxShadow{Y: 4, Blur: 12, Color: s.RGBA(0, 0, 0, 0.28)}),
								s.Padding(7*scale, 10*scale),
								s.Gap(2*scale),
								s.Overflow(s.Clip),
								s.Cursor(s.CursorPointer),
							).OnClick(func() {
								st.SelectedNodeID.Set(node.ID)
							}).Children(func() {
								ui.Row().Style(s.Align(s.Center), s.Gap(5*scale), s.Width(s.Fill)).Children(func() {
									ui.Box().Style(s.Width(7*scale), s.Height(7*scale), s.Radius(4*scale), s.Background(dotCol), s.Shrink(0))
									ui.Text(node.Title).Style(
										s.FontSize(11*scale), s.FontWeight(s.Semibold),
										s.TextColor(s.Palette.Text),
										s.SingleLine(true), s.Grow(1), s.MinWidth(0),
									)
									if node.Badge != "" {
										ui.Text(node.Badge).Style(
											s.FontSize(9*scale),
											s.TextColor(s.Hex("#11111b")),
											s.Background(dotCol),
											s.Radius(4*scale),
											s.Padding(1*scale, 4*scale),
											s.Shrink(0),
										)
									}
								})
								if node.Address != "" {
									ui.Text(node.Address).Style(s.FontSize(9.5*scale), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								}
								if node.LatencyText != "" || node.ScopeLabel != "" {
									meta := node.ScopeLabel
									if node.LatencyText != "" {
										if meta != "" {
											meta += " · "
										}
										meta += node.LatencyText
									}
									ui.Text(meta).Style(s.FontSize(9*scale), s.TextColor(s.Palette.TextMuted), s.SingleLine(true))
								}
							})
						}
					})
				})

				renderTopologyInspector(app, st, graph, selectedNode)
			})
		})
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

func renderTopologyInspector(app *AppState, st *TopologyUIState, graph TopologyGraph, node *TopologyNode) {
	ui.Column().Style(
		s.Width(276), s.Height(s.Fill), s.Shrink(0),
		s.Background(s.Palette.Surface),
		s.BorderWidth(1), s.BorderColor(s.Palette.Border),
		s.Radius(8), s.Padding(12), s.Gap(8), s.Overflow(s.Clip),
	).Children(func() {
		ui.Row().Style(s.Align(s.Center), s.Justify(s.SpaceBetween), s.Width(s.Fill)).Children(func() {
			ui.Text(app.T("topo.inspector_title")).Style(s.FontSize(12.5), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
			if node != nil {
				SecondaryButtonSM(app.T("topo.act_close"), func() {
					st.SelectedNodeID.Set("")
				})
			}
		})

		ui.ScrollView().KeepScrollbars(true).Style(s.Width(s.Fill), s.Grow(1), s.MinHeight(0)).Children(func() {
			ui.Column().Style(s.Gap(8), s.Width(s.Fill), s.PaddingRight(4)).Children(func() {
				if node == nil {
					ui.Text(app.T("topo.inspector_empty")).Style(s.FontSize(11), s.TextColor(s.Palette.TextMuted))
					ui.Column().Style(s.Gap(6), s.Padding(8, 0, 0, 0)).Children(func() {
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Box().Style(s.Width(16), s.Height(2), s.Background(s.Hex("#a6e3a1")))
							ui.Text(app.T("topo.legend_active")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						})
						ui.Row().Style(s.Align(s.Center), s.Gap(6)).Children(func() {
							ui.Box().Style(s.Width(16), s.Height(2), s.Background(s.RGBA(136, 142, 168, 0.75)))
							ui.Text(app.T("topo.legend_saved")).Style(s.FontSize(10.5), s.TextColor(s.Palette.TextMuted))
						})
					})
					return
				}

				kv := func(label, val string) {
					if strings.TrimSpace(val) == "" {
						return
					}
					ui.Column().Style(s.Gap(1), s.Width(s.Fill)).Children(func() {
						ui.Text(label).Style(s.FontSize(9.5), s.TextColor(s.Palette.TextMuted))
						ui.Text(val).Style(s.FontSize(11), s.TextColor(s.Palette.Text))
					})
				}
				ui.Text(node.Title).Style(s.FontSize(13), s.FontWeight(s.Semibold), s.TextColor(s.Palette.Text))
				kv(app.T("topo.field_type"), topologyNodeKindLabel(app, node.Kind))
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

func absF32(v float32) float32 {
	if v < 0 {
		return -v
	}
	return v
}

func topologyNodeKindLabel(app *AppState, kind TopologyNodeKind) string {
	key := "topo.kind." + string(kind)
	if app != nil {
		if loc := app.T(key); loc != "" && loc != key {
			return loc
		}
	}
	return string(kind)
}
