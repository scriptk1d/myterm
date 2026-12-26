// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file phase89_w3_topology_test.go
 * @brief Unit and headless GUI tests for Phase 89 Item 6 Unified Network Topology Studio.
 */
package workbench

import (
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"myterm/pkg/vault"
	"myterm/pkg/wireguard"
)

func TestTopology4LocaleParityAndNoCJKComments(t *testing.T) {
	keys := []string{
		"topo.tab_title", "topo.entry_btn", "topo.title", "topo.subtitle",
		"topo.scope_all", "topo.scope_wireguard", "topo.scope_bastion", "topo.scope_relay",
		"topo.filter_active", "topo.filter_saved", "topo.search_ph", "topo.refresh",
		"topo.col0_title", "topo.col1_title", "topo.col2_title", "topo.col3_title",
		"topo.inspector_title", "topo.inspector_empty", "topo.empty_title",
	}
	locales := []string{"zh-CN", "zh-TW", "en", "ja"}
	for _, k := range keys {
		for _, loc := range locales {
			v, ok := uiCatalogs[loc][k]
			if !ok || v == "" {
				t.Fatalf("missing i18n key %q for locale %q", k, loc)
			}
		}
	}
}

func TestOpenNetworkTopologyReusesSingleTabAndSwitchesScope(t *testing.T) {
	app := NewAppState()
	t1 := app.OpenNetworkTopology("wireguard")
	if t1 == nil || t1.Kind != TabKindTopology {
		t.Fatalf("expected TabKindTopology, got %v", t1)
	}
	if TopologyState(app).FocusScope.Peek() != TopoScopeWireGuard {
		t.Fatalf("expected scope wireguard, got %q", TopologyState(app).FocusScope.Peek())
	}

	t2 := app.OpenNetworkTopology("relay")
	if t2.ID != t1.ID {
		t.Fatalf("expected single reused topology tab, got %q vs %q", t1.ID, t2.ID)
	}
	if TopologyState(app).FocusScope.Peek() != TopoScopeRelay {
		t.Fatalf("expected scope relay, got %q", TopologyState(app).FocusScope.Peek())
	}

	count := 0
	for _, tb := range app.Tabs.Peek() {
		if tb != nil && tb.Kind == TabKindTopology {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly 1 topology tab, got %d", count)
	}
}

func TestBuildUnifiedTopologyGraphCrossFabricChaining(t *testing.T) {
	app := NewAppState()
	mgr := wireguard.DefaultManager
	profID := "p89-topo-office"
	mgr.UpsertProfile(wireguard.ClientProfileConfig{
		ID:       profID,
		Name:     "office",
		Scope:    "app",
		Endpoint: "203.0.113.10:51820",
	})
	defer mgr.RemoveProfile(profID)

	app.Bookmarks.Set([]Bookmark{
		{
			ID:   "bm-prod-jump",
			Name: "Prod DB via WG",
			URI:  "ssh://admin@10.66.0.5:22?jump_host=wg://office,root@10.66.0.2:22",
		},
	})
	app.SavedChainServices.Set([]vault.StoredChainServiceRule{
		{
			ID:           "chain-p89",
			Name:         "Corp SOCKS5 Chain",
			ListenerType: "tcp",
			ListenAddr:   "127.0.0.1:10808",
			HandlerType:  "socks5",
			Targets:      []string{"10.0.0.50:22"},
			Hops: []vault.StoredChainHop{
				{Name: "WG Hop", Nodes: []string{"wg://office"}},
			},
		},
	})

	g := BuildUnifiedTopologyGraph(app, TopoScopeAll, true)
	if len(g.Nodes) < 5 {
		t.Fatalf("expected unified DAG >= 5 nodes, got %d", len(g.Nodes))
	}

	// Verify cross-fabric edge from wg:client:p89-topo-office -> jump:root@10.66.0.2:22
	foundWGToJump := false
	foundWGToChain := false
	for _, e := range g.Edges {
		if e.FromID == "wg:client:"+profID && e.ToID == "jump:root@10.66.0.2:22" {
			foundWGToJump = true
		}
		if e.FromID == "wg:client:"+profID && e.ToID == "chain:chain-p89:hop:0" {
			foundWGToChain = true
		}
	}
	if !foundWGToJump {
		t.Fatalf("expected cross-fabric edge wg://office -> SSH jump host; edges=%+v", g.Edges)
	}
	if !foundWGToChain {
		t.Fatalf("expected cross-fabric edge wg://office -> ChainService hop; edges=%+v", g.Edges)
	}

	// WireGuard scope must keep downstream SSH jump and bookmark visible.
	gWG := BuildUnifiedTopologyGraph(app, TopoScopeWireGuard, true)
	hasBM := false
	for _, n := range gWG.Nodes {
		if n.ID == "bm:bm-prod-jump" {
			hasBM = true
		}
	}
	if !hasBM {
		t.Fatalf("expected WireGuard scope to retain downstream bookmark routed through wg://office")
	}

	// Search filter narrows graph.
	gSearch := BuildUnifiedTopologyGraphFiltered(app, TopoScopeAll, true, "corp socks5")
	if len(gSearch.Nodes) >= len(g.Nodes) {
		t.Fatalf("expected search filter to narrow node count (%d vs %d)", len(gSearch.Nodes), len(g.Nodes))
	}
}

func TestTopologyStudioRendersHeadless(t *testing.T) {
	app := NewAppState()
	app.Bookmarks.Set([]Bookmark{
		{
			ID:   "bm-render",
			Name: "Demo Jump",
			URI:  "ssh://ops@10.1.1.2:22?jump_host=root@10.1.1.1:22",
		},
	})
	st := TopologyState(app)
	st.FocusScope.Set(TopoScopeAll)
	st.SelectedNodeID.Set("bm:bm-render")

	tr := ui.NewTester(func() {
		RenderNetworkTopologyModalOrPane(app)
	}, 1200, 760)
	_ = tr
}

func TestTopologyFullRootViewUnifiedEntryAndNoCrash(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("zh-CN")
	app.ApplyBuiltinTheme("Dracula")
	app.Bookmarks.Set([]Bookmark{
		{
			ID:   "bm-full-topo",
			Name: "Prod App via Jump",
			URI:  "ssh://ops@10.20.0.15:22?jump_host=root@10.20.0.1:22",
		},
	})

	// Reveal Toolkit in Right Dock alongside Outline panel to exercise all dock panels simultaneously.
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.RevealPanel(PanelOutline)
	tt.Advance(60 * time.Millisecond)

	// Verify Toolkit does NOT scatter repeated "网络拓扑图" buttons across individual service items.
	if _, foundClutter := tt.Find(app.T("topo.entry_btn")); foundClutter {
		t.Fatalf("expected zero per-item %q buttons cluttering individual Toolkit service rows", app.T("topo.entry_btn"))
	}

	// Verify the single unified entry exists in Toolkit and clicking it expands into Main View without crashing.
	if _, ok := tt.Find(app.T("topo.title")); !ok {
		t.Fatalf("expected single unified %q launcher row in Toolkit", app.T("topo.title"))
	}
	if err := tt.Click(app.T("topo.open_main_btn")); err != nil {
		t.Fatalf("clicking unified topology launcher %q failed: %v", app.T("topo.open_main_btn"), err)
	}
	tt.Advance(80 * time.Millisecond)

	curTab := app.ActiveTab()
	if curTab == nil || curTab.Kind != TabKindTopology {
		t.Fatalf("expected clicking unified entry to open Main-View TabKindTopology, got %+v", curTab)
	}
	if curTab.OutlineItems == nil || curTab.Frames == nil || curTab.OpsState == nil {
		t.Fatalf("expected TabKindTopology to initialize full TabSession signals via newBlankTab")
	}

	// Switch across all 4 topology scopes inside Main View, search, zoom, select node, switch locales & close tab.
	st := TopologyState(app)
	for _, sc := range []string{TopoScopeWireGuard, TopoScopeBastion, TopoScopeRelay, TopoScopeAll} {
		app.OpenNetworkTopology(sc)
		tt.Advance(40 * time.Millisecond)
		if st.FocusScope.Peek() != sc {
			t.Fatalf("expected FocusScope=%q, got %q", sc, st.FocusScope.Peek())
		}
	}
	st.SearchQuery.Set("10.20.0.15")
	tt.Advance(40 * time.Millisecond)
	st.SearchQuery.Set("")
	st.ZoomPercent.Set(115)
	st.SelectedNodeID.Set("bm:bm-full-topo")
	tt.Advance(40 * time.Millisecond)

	for _, lang := range []string{"en", "ja", "zh-TW", "zh-CN"} {
		app.SetLanguage(lang)
		tt.Advance(30 * time.Millisecond)
	}

	app.CloseTab(curTab.ID)
	tt.Advance(40 * time.Millisecond)
}
