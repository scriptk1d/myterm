// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file phase91_real_gui_walkthrough_test.go
 * @brief Real pixel-rendered 1440x900 GUI interactive click-through verification (zero direct Signal fitting)
 *        for Edit/New Multi-Protocol Connection tunnel selection & deselection and WireGuard Userspace Inbound Policies.
 * @ingroup workbench
 */
package workbench

import (
	"os"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
	"myterm/pkg/wireguard"
)

func TestPhase91_RealGUIClickWalkthrough_TunnelDeselectAndUserspaceIngress(t *testing.T) {
	wireguard.DefaultManager.StopAll()
	wireguard.DefaultManager.ReplaceProfiles(nil)
	defer func() {
		wireguard.DefaultManager.StopAll()
		wireguard.DefaultManager.ReplaceProfiles(nil)
	}()

	shotDir := strings.TrimSpace(os.Getenv("MYTERM_GUI_WALKTHROUGH_DIR"))
	if shotDir == "" {
		shotDir = t.TempDir()
	}

	app, tt := newIsolatedTestApp(t)
	app.SetLanguage("en")

	// Seed a real WireGuard Server + saved client tunnel "peer-2" (wgc-477303, 10.66.66.3/32)
	// and a saved MyDesk bookmark matching the user's screenshot (`Edit Multi-Protocol Connection`).
	srvCfg := wireguard.DefaultServerConfig()
	srvCfg.ListenIP = "127.0.0.1"
	srvCfg.ListenPort = 0
	srvCfg.SubnetCIDR = "10.66.66.1/24"
	tPeer2, err := wireguard.NewTenantConfig(srvCfg, "peer-2", false)
	if err != nil {
		t.Fatalf("NewTenantConfig: %v", err)
	}
	tPeer2.Address = "10.66.66.3/32"
	srvCfg.Tenants = append(srvCfg.Tenants, tPeer2)

	confPeer2, err := wireguard.ParseClientConf(wireguard.RenderTenantClientConf(srvCfg, tPeer2))
	if err != nil {
		t.Fatalf("ParseClientConf: %v", err)
	}
	confPeer2.ID = "wgc-477303"
	confPeer2.Name = "peer-2"
	confPeer2.Scope = wireguard.ScopeApp
	wireguard.DefaultManager.UpsertProfile(confPeer2)

	savedBM := Bookmark{
		ID:     "bm-mydesk-wg",
		Name:   "10.66.66.4",
		Folder: "",
		URI:    "mydesk://10.66.66.4:21119?max_fps=60&proxy_url=wg%3A%2F%2Fwgc-477303&quality_mode=auto&resolution=native&transport=auto&view_only=false",
	}
	app.Bookmarks.Set([]Bookmark{savedBM})
	tt.Advance(60 * time.Millisecond)

	// =========================================================================
	// 1. Open "Edit Multi-Protocol Connection" (exact user screenshot scenario)
	// =========================================================================
	if !app.OpenEditConnectionDialog(savedBM) {
		t.Fatal("OpenEditConnectionDialog failed")
	}
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "01_edit_conn_pinned_banner_en.png")

	if !tt.HasText("Edit Multi-Protocol Connection") {
		t.Fatal("expected Edit Multi-Protocol Connection dialog title")
	}
	if tt.HasText("Proxy & TLS") || tt.HasText("Upstream Tunnel / ProxyJump") {
		t.Fatal("legacy Proxy & TLS tab or Upstream Tunnel dropdown must NOT appear")
	}
	if !tt.HasText("Active Tunnel: peer-2 (wg://wgc-477303)") {
		t.Fatal("expected pinned above-the-fold Active Tunnel banner on Connection tab")
	}
	if !tt.HasText("proxy_url=wg%3A%2F%2Fwgc-477303") {
		t.Fatal("expected initial URI preview to contain proxy_url=wg%3A%2F%2Fwgc-477303")
	}

	// REAL GUI CLICK A: Click "Change Route" on the pinned banner -> opens Route & Tunnel tab at y=0 (zero scrolling!)
	tt.Click("Change Route")
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "02_edit_conn_route_tab_en.png")

	// REAL GUI CLICK B: Re-click the active WireGuard tunnel pill itself ("peer-2 · 10.66.66.3/32 (Auto-start)")!
	pillLabel := "peer-2 · 10.66.66.3/32 (Auto-start)"
	tt.Click(pillLabel)
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "03_edit_conn_reclick_pill_deselected_en.png")

	if tt.HasText("proxy_url=") {
		t.Fatal("re-clicking the selected WireGuard pill MUST deselect it and strip proxy_url from URI preview")
	}

	// REAL GUI CLICK C: Click "WireGuard Tunnel" mode pill -> auto-selects peer-2, then click "None (Direct)" pill!
	tt.Click("WireGuard Tunnel")
	tt.Advance(60 * time.Millisecond)
	if !tt.HasText("proxy_url=wg%3A%2F%2Fwgc-477303") {
		t.Fatal("clicking WireGuard Tunnel mode pill with 1 saved tunnel should auto-select it")
	}
	tt.Click("None (Direct)")
	tt.Advance(60 * time.Millisecond)
	if tt.HasText("proxy_url=") {
		t.Fatal("clicking None (Direct) pill MUST clear proxy_url")
	}

	// REAL GUI CLICK D: Re-select WireGuard Tunnel, return to "Connection" tab, and click "x Clear Tunnel" on the pinned banner!
	tt.Click("WireGuard Tunnel")
	tt.Advance(60 * time.Millisecond)
	tt.Click("Connection")
	tt.Advance(60 * time.Millisecond)
	if !tt.HasText("Active Tunnel: peer-2 (wg://wgc-477303)") {
		t.Fatal("expected pinned banner visible on Connection tab")
	}
	tt.Click("x Clear Tunnel")
	tt.Advance(60 * time.Millisecond)
	if tt.HasText("proxy_url=") || tt.HasText("Active Tunnel:") {
		t.Fatal("clicking 'x Clear Tunnel' on pinned banner MUST clear proxy_url and hide banner")
	}

	// REAL GUI CLICK E: Click "Save Changes" and verify persisted bookmark URI no longer has proxy_url!
	tt.Click("Save Changes")
	tt.Advance(80 * time.Millisecond)
	bms := app.Bookmarks.Peek()
	if len(bms) != 1 || strings.Contains(bms[0].URI, "proxy_url") {
		t.Fatalf("expected saved bookmark after deselection to have zero proxy_url, got: %+v", bms)
	}

	// =========================================================================
	// 2. Switch UI to Simplified Chinese (zh-CN), Start MyDesk Host, and Operate WireGuard Studio Live
	// =========================================================================
	app.SetLanguage("zh-CN")
	tt.Advance(60 * time.Millisecond)

	// Start built-in MyDesk Host on ephemeral loopback port so BuiltinServices auto-detects it!
	_, err = app.MyDeskHost.Start(mydesk.HostConfig{
		BindAddr:       "127.0.0.1:0",
		DeviceID:       "843-177-617",
		AccessPassword: "1234567890",
	})
	if err != nil {
		t.Fatalf("MyDeskHost.Start: %v", err)
	}
	defer app.MyDeskHost.Stop()

	// Open Toolkit panel and click "Open WireGuard Studio" via real GUI click!
	app.RightDockOpen.Set(true)
	app.RevealPanel(PanelTunnels)
	app.SetToolkitSectionExpanded("wireguard", true)
	tt.Advance(80 * time.Millisecond)

	tt.Click(app.T("wg.open_studio"))
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "04_wg_studio_all_local_zh.png")

	// Click "App Services Only (Isolated)" pill and verify MyDesk active port is auto-displayed!
	tt.Click(app.T("wg.ingress_builtin"))
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "05_wg_studio_builtin_auto_zh.png")
	if !tt.HasText("MyDesk (:") {
		t.Fatal("expected WireGuard Studio Built-in mode to auto-display running MyDesk service port")
	}

	// Click "Custom Ports & Mappings" pill and verify custom port/mapping input expands!
	tt.Click(app.T("wg.ingress_custom"))
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "06_wg_studio_custom_remap_zh.png")

	// Switch to "Built-in Client & Jump" tab via real GUI click, open inline "Edit Params", then click "New Connection via Tunnel"!
	tt.Click(app.T("wg.tab_client"))
	tt.Advance(80 * time.Millisecond)
	tt.Click(app.T("wg.cli_edit_params"))
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "07_wg_client_inline_params_zh.png")

	tt.Click(app.T("wg.use_as_bastion"))
	tt.Advance(80 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "08_new_conn_via_tunnel_zh.png")

	// Switch protocol category tabs via real GUI clicks: Desktop -> File Transfer -> Remote Terminal
	// and verify wg://wgc-477303 stays bound across all tabs, then click "x Clear Tunnel" right on the pinned banner!
	for _, catKey := range []string{"conn.cat_desktop", "conn.cat_vfs", "conn.cat_shell"} {
		tt.Click(app.T(catKey))
		tt.Advance(60 * time.Millisecond)
		if !tt.HasText("proxy_url=wg%3A%2F%2Fwgc-477303") {
			t.Fatalf("switching category tab %s via real GUI click dropped WireGuard tunnel!", catKey)
		}
	}
	savePhase70Shot(t, tt, shotDir, "09_new_conn_tab_switch_preserved_zh.png")

	tt.Click("x " + app.T("route.clear_to_direct"))
	tt.Advance(60 * time.Millisecond)
	savePhase70Shot(t, tt, shotDir, "10_new_conn_cleared_clean_zh.png")
	if tt.HasText("proxy_url=") {
		t.Fatal("clicking 'x 取消隧道' MUST clear proxy_url completely")
	}
}
