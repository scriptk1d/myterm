/**
 * @file phase55_v149_toolkit_lan_subnet_newconn_layout_test.go
 * @brief End-to-end GUI & protocol verification for `myterm v1.49.0`:
 *        1. `PanelTunnels` renamed to `Toolkit` (`Toolkit`) across all 4 locales with the 6-button filter grid removed.
 *        2. All Toolkit service items collapsed by default with uniform leading vector icons (including `IconDisplay`
 *           on Computer Screen Web Share), right-aligned On/Off `RoleSwitch` toggles that start/stop services while collapsed,
 *           and click-header expand/collapse for detailed settings.
 *        3. LAN & Subnet / CIDR / IP Range / Single-IP host discovery (`ParseLANProbeTargetSpec` + UDP `MYDESK-LAN-1`
 *           + TCP `MRDP` `ServerHello` banner fallback when UDP broadcast is disabled/blocked across L3 subnets).
 *        4. MyDesk Client completely removed from `Toolkit` and unified inside `New Connection -> Graphical Desktop -> MyDesk`
 *           with inline LAN/Subnet Discovery picker, 1-click fill, and Device-ID-only or IP connection support.
 *        5. MyDesk Host card layout fix (no redundant IP bind input, no raw IP repetition in active status, spacious
 *           2-column Codec Quality + `60 FPS` dropdown without `"60 F..."` truncation) and Remote Desktop Viewer HUD
 *           localized, unclipped display selector (localized Primary / All Screens / Screen N labels instead of raw `screen:pr...`).
 * @ingroup workbench
 */
package workbench

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"myterm/pkg/mydesk"
)

func TestPhase55ToolkitRenameCollapseSwitchesAndUniformIcons(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer func() {
		app.StopWebScreenShare()
		app.StopHTTPFileShare()
		app.StopMyDeskHost()
		app.StopMyDeskRelayHub()
	}()

	app.SetLanguage("zh-CN")
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(320)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	tt.Advance(45 * time.Millisecond)

	// 1. Panel title is now localized as Toolkit, and the 6 legacy filter selector blocks are completely gone
	if !tt.HasText("工具集") {
		t.Fatal("expected redesigned sidebar panel title '工具集' in zh-CN")
	}
	for _, legacyFilter := range []string{"全部服务", "远程控制", "CF 穿透", "屏幕共享", "文件共享", "端口与链转发"} {
		if _, found := tt.Find(legacyFilter); found {
			t.Fatalf("legacy filter selector block %q MUST NOT exist in redesigned Toolkit panel", legacyFilter)
		}
	}

	// Verify 4-locale panel title mapping
	for _, tc := range []struct {
		lang string
		want string
	}{
		{"en", "Toolkit"},
		{"zh-TW", "工具集"},
		{"ja", "ツールキット"},
		{"zh-CN", "工具集"},
	} {
		app.SetLanguage(tc.lang)
		tt.Advance(25 * time.Millisecond)
		if got := app.PanelTitlePeek(PanelTunnels); got != tc.want {
			t.Fatalf("[%s] expected PanelTitlePeek(PanelTunnels)=%q, got %q", tc.lang, tc.want, got)
		}
	}

	// 2. All items start COLLAPSED by default: inner detail texts MUST NOT clutter the sidebar
	for _, innerDetail := range []string{
		app.TP("mydesk.lbl_device_id"),
		app.TP("fileshare.pick_dir_btn"),
		app.TP("toolkit.lan_local_bcast"),
	} {
		if tt.HasText(innerDetail) {
			t.Fatalf("expected inner detail %q to be hidden while Toolkit items are collapsed by default", innerDetail)
		}
	}

	// 3. Uniform leading icons: webshare, fileshare, and mydesk collapsed header buttons align identically
	wsBtn, okWS := tt.Find(app.TP("webshare.title"))
	fsBtn, okFS := tt.Find(app.TP("fileshare.title"))
	mdBtn, okMD := tt.Find(app.TP("mydesk.title"))
	if !okWS || !okFS || !okMD {
		t.Fatalf("expected collapsed Toolkit headers to mount cleanly (ws=%v fs=%v md=%v)", okWS, okFS, okMD)
	}
	if diff := wsBtn.X - fsBtn.X; diff < -1.5 || diff > 1.5 {
		t.Fatalf("expected WebScreenShare and HTTPFileShare header buttons to align horizontally: ws.X=%.1f fs.X=%.1f", wsBtn.X, fsBtn.X)
	}
	if diff := mdBtn.X - fsBtn.X; diff < -1.5 || diff > 1.5 {
		t.Fatalf("expected MyDesk and HTTPFileShare header buttons to align horizontally: md.X=%.1f fs.X=%.1f", mdBtn.X, fsBtn.X)
	}

	// 4. Right-side Switch toggles service ON and OFF directly while staying collapsed!
	tmpDir := t.TempDir()
	app.HTTPFileShareUI.RootDir.Set(tmpDir)
	app.HTTPFileShareUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")
	app.MyDeskUI.DiscoveryPort = -1
	tt.Advance(20 * time.Millisecond)

	if err := tt.Click("启动共享"); err != nil {
		t.Fatalf("Click right-side Switch ('启动共享') on collapsed HTTP File Share item failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if !app.HTTPFileShareUI.Running.Peek() {
		t.Fatal("expected HTTP File Share to start via right-side Switch while collapsed")
	}
	if tt.HasText(app.TP("fileshare.pick_dir_btn")) {
		t.Fatal("toggling right-side Switch MUST keep the item collapsed without expanding detailed settings")
	}
	if err := tt.Click("停止共享"); err != nil {
		t.Fatalf("Click right-side Switch ('停止共享') on collapsed HTTP File Share item failed: %v", err)
	}
	tt.Advance(30 * time.Millisecond)
	if app.HTTPFileShareUI.Running.Peek() {
		t.Fatal("expected HTTP File Share to stop via right-side Switch")
	}

	// 5. Clicking the item header expands detailed settings; clicking again collapses it
	if err := tt.Click(app.TP("mydesk.title")); err != nil {
		t.Fatalf("Click MyDesk header to expand failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !tt.HasText(app.TP("mydesk.lbl_device_id")) {
		t.Fatal("expected MyDesk detailed settings to appear after clicking MyDesk header")
	}
	// Verify MyDesk Client (legacy embedded client block) is NOT rendered inside Toolkit!
	if tt.HasText(app.TP("mydesk.quick_title")) {
		t.Fatal("MyDesk Client section MUST NOT appear inside Toolkit (unified in New Connection)")
	}

	if err := tt.Click(app.TP("mydesk.title")); err != nil {
		t.Fatalf("Click MyDesk header to collapse failed: %v", err)
	}
	tt.Advance(35 * time.Millisecond)
	if tt.HasText(app.TP("mydesk.lbl_device_id")) {
		t.Fatal("expected MyDesk detailed settings to collapse after clicking MyDesk header again")
	}
}

func TestPhase55MyDeskHostLayoutNoRedundantIPAnd60FPSUnclipped(t *testing.T) {
	app, tt := newIsolatedTestApp(t)
	defer func() {
		app.StopMyDeskHost()
		app.StopMyDeskRelayHub()
	}()

	// Narrow 296px right sidebar (reproducing the exact narrow dock geometry from user's screenshot)
	app.SetLanguage("zh-CN")
	app.RightDockOpen.Set(true)
	app.RightSidebarWidth.Set(296)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	app.SetToolkitSectionExpanded("mydesk", true)

	app.MyDeskUI.HubBindAddr.Set("127.0.0.1:0")
	hubAddr, err := app.StartMyDeskRelayHub()
	if err != nil {
		t.Fatalf("StartMyDeskRelayHub: %v", err)
	}
	app.MyDeskUI.SelectedNIC.Set("127.0.0.1")
	app.MyDeskUI.RelayAddr.Set(hubAddr)
	app.MyDeskUI.RequireApproval.Set(false)
	app.MyDeskUI.DiscoveryPort = -1
	app.MyDeskUI.TargetFPS.Set(60)
	app.MyDeskUI.BindAddr.Set("127.0.0.1:0")

	if err := app.StartMyDeskHost(); err != nil {
		t.Fatalf("StartMyDeskHost: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for !app.MyDeskUI.RelayConnected.Peek() && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}

	// Connect a live viewer so ConnectedViewers list renders in active status box
	listenAddr := app.MyDeskHost.Snapshot().ListenAddr
	h, pStr, _ := net.SplitHostPort(listenAddr)
	pNum, _ := strconv.Atoi(pStr)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cli, err := mydesk.DialClient(ctx, mydesk.ClientConfig{
		Host:     h,
		Port:     pNum,
		Password: app.MyDeskUI.AccessPassword.Peek(),
	})
	if err != nil {
		t.Fatalf("DialClient: %v", err)
	}
	defer cli.Close()

	app.MyDeskUI.ConnectedViewers.Set(app.MyDeskHost.Viewers())
	tt.Advance(60 * time.Millisecond)

	// 1. Verify "60 FPS" dropdown outer container & unclipped full text (no "60 F..." 78px truncation!)
	fpsBox, okBox := tt.Find("MyDesk Host FPS")
	if !okBox {
		t.Fatal("expected 'MyDesk Host FPS' SelectNamed box in expanded MyDesk Host settings")
	}
	if fpsBox.W < 105 {
		t.Fatalf("expected spacious 2-column 'MyDesk Host FPS' dropdown box width >= 105px even in 296px narrow sidebar, got W=%.1f", fpsBox.W)
	}
	if !tt.HasText("60 FPS") {
		t.Fatal("expected full unclipped '60 FPS' text inside MyDesk Host FPS selector")
	}

	// 2. Verify active Relay status does NOT repeat raw hub IP `(127.0.0.1:...)`
	if tt.HasText("● " + app.TP("mydesk.relay_online") + " (" + hubAddr + ")") {
		t.Fatalf("active status should NOT repeat raw relay IP (%s)", hubAddr)
	}
	if !tt.HasText("● " + app.TP("mydesk.relay_online")) {
		t.Fatal("expected clean '● 中继在线' status badge without redundant IP")
	}

	// 3. Verify replaceMyDeskBindPort preserves chosen NIC IP when editing compact port
	updated := replaceMyDeskBindPort("192.168.50.10:21119", "192.168.50.10", "21199")
	if updated != "192.168.50.10:21199" {
		t.Fatalf("replaceMyDeskBindPort mismatch: got %q", updated)
	}
}

func TestPhase55LANSubnetIPDiscoveryAndUnifiedNewConnectionMyDesk(t *testing.T) {
	// 1. Unit-verify CIDR, IPv4 range, single IP, and oversized subnet guard in ParseLANProbeTargetSpec
	_, ipsCIDR, pOver, err := mydesk.ParseLANProbeTargetSpec("172.20.5.0/29", mydesk.DefaultDiscoveryPort)
	if err != nil || len(pOver) != 0 || len(ipsCIDR) != 6 {
		t.Fatalf("expected 6 usable host IPs for /29 CIDR, got len=%d portOver=%v err=%v", len(ipsCIDR), pOver, err)
	}
	_, ipsRange, _, err := mydesk.ParseLANProbeTargetSpec("172.20.5.10-14", mydesk.DefaultDiscoveryPort)
	if err != nil || len(ipsRange) != 5 || ipsRange[0] != "172.20.5.10" || ipsRange[4] != "172.20.5.14" {
		t.Fatalf("unexpected IPv4 dash range parse: ips=%v err=%v", ipsRange, err)
	}
	_, ipsSinglePort, pSingleMap, err := mydesk.ParseLANProbeTargetSpec("172.20.5.150:21129", mydesk.DefaultDiscoveryPort)
	if err != nil || len(ipsSinglePort) != 1 || pSingleMap["172.20.5.150"] != 21129 || ipsSinglePort[0] != "172.20.5.150" {
		t.Fatalf("unexpected single IP:Port parse: ips=%v portMap=%v err=%v", ipsSinglePort, pSingleMap, err)
	}
	if _, _, _, err := mydesk.ParseLANProbeTargetSpec("10.0.0.0/16", mydesk.DefaultDiscoveryPort); err == nil {
		t.Fatal("expected /16 CIDR (>4096 hosts) to return validation error")
	}

	// 2. Start a live MyDesk Host with UDP LAN discovery DISABLED (`DisableLANDiscovery: true`) to prove
	//    cross-subnet TCP `MRDP` `ServerHello` banner probing discovers hosts even when UDP broadcast is blocked!
	hs := mydesk.NewHostServer()
	defer hs.Stop()
	listenAddr, err := hs.Start(mydesk.HostConfig{
		BindAddr:            "127.0.0.1:0",
		DeviceID:            "619-402-835",
		AccessPassword:      "SubNet#149",
		AllowInput:          true,
		RequireApproval:     false,
		DisableLANDiscovery: true,
	})
	if err != nil {
		t.Fatalf("hs.Start: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(listenAddr)
	directPort, _ := strconv.Atoi(portStr)

	app, tt := newIsolatedTestApp(t)
	defer func() {
		for _, tab := range app.Tabs.Peek() {
			tab.Shutdown()
		}
	}()

	app.SetLanguage("zh-CN")
	app.RightDockOpen.Set(true)
	app.MovePanelToZone(PanelTunnels, ZoneRightTop)
	app.RevealPanel(PanelTunnels)
	tt.Advance(35 * time.Millisecond)

	// Expand LAN and Subnet Discovery in Toolkit, enter CIDR `127.0.0.1/32` (with BindAddr port = directPort), and scan!
	if err := tt.Click(app.TP("toolkit.lan_title")); err != nil {
		t.Fatalf("Click LAN Discovery Toolkit header failed: %v", err)
	}
	app.MyDeskUI.BindAddr.Set(fmt.Sprintf("0.0.0.0:%d", directPort))
	app.MyDeskUI.DiscoveryPort = 65530 // unused UDP port -> proves TCP ServerHello banner fallback succeeds!
	app.MyDeskUI.LANSubnetTarget.Set("127.0.0.1/32")
	tt.Advance(25 * time.Millisecond)

	app.ScanMyDeskLAN()
	deadline := time.Now().Add(3500 * time.Millisecond)
	for len(app.MyDeskUI.DiscoveredLANPeers.Peek()) == 0 && time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(25 * time.Millisecond)
	}
	peers := app.MyDeskUI.DiscoveredLANPeers.Peek()
	if len(peers) == 0 {
		t.Fatalf("expected TCP ServerHello subnet probe on 127.0.0.1/32:%d to discover HostServer (err=%q)", directPort, app.MyDeskUI.LANScanError.Peek())
	}
	if peers[0].DeviceID != "619-402-835" || peers[0].Port != directPort {
		t.Fatalf("unexpected discovered peer metadata: %+v", peers[0])
	}

	// 3. Click New Connection button on the discovered peer in Toolkit -> opens unified `New Connection -> Graphical Desktop -> MyDesk`
	if err := tt.Click(app.TP("toolkit.lan_new_conn_btn")); err != nil {
		t.Fatalf("Click '新建连接' on discovered peer failed: %v", err)
	}
	tt.Advance(40 * time.Millisecond)
	if !app.NewConnOpen.Peek() || app.DraftState.SelectedDriver.Peek() != "mydesk" {
		t.Fatalf("expected New Connection dialog open on driver 'mydesk', got open=%v drv=%q", app.NewConnOpen.Peek(), app.DraftState.SelectedDriver.Peek())
	}
	if gotHost := app.DraftState.strSig("mydesk", "host").Peek(); gotHost != "127.0.0.1" {
		t.Fatalf("expected pre-filled host=127.0.0.1, got %q", gotHost)
	}
	if gotID := app.DraftState.strSig("mydesk", "device_id").Peek(); gotID != "619-402-835" {
		t.Fatalf("expected pre-filled device_id=619-402-835, got %q", gotID)
	}
	if !tt.HasText(app.TP("conn.mydesk_scan_title")) {
		t.Fatal("expected inline LAN/Subnet Discovery helper inside New Connection -> MyDesk")
	}

	// Fill E2EE password and click Connect inside unified New Connection dialog!
	app.DraftState.strSig("mydesk", "password").Set("SubNet#149")
	tt.Advance(25 * time.Millisecond)
	if err := tt.Click(app.TP("conn.connect")); err != nil {
		t.Fatalf("Click Connect in New Connection -> MyDesk failed: %v", err)
	}

	var deskTab *TabSession
	deadline = time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		tt.Advance(40 * time.Millisecond)
		for _, tab := range app.Tabs.Peek() {
			if strings.HasPrefix(tab.RawURI, "mydesk://") && tab.Session() != nil {
				deskTab = tab
				break
			}
		}
		if deskTab != nil {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if deskTab == nil {
		t.Fatal("expected unified New Connection -> MyDesk tab to establish live E2EE session")
	}

	// 4. Verify Viewer HUD monitor selector shows localized localized Primary display label (NOT raw truncated "screen:pr...")!
	for i := 0; i < 4; i++ {
		tt.Advance(40 * time.Millisecond)
		time.Sleep(20 * time.Millisecond)
	}
	if tt.HasText("screen:primary") || tt.HasText("screen:pr...") {
		t.Fatal("Viewer HUD MUST NOT display raw 'screen:primary' wire ID; expected localized '主屏幕'")
	}
	dispBox, okDispBox := tt.Find("MyDesk HUD Display")
	if !okDispBox || !tt.HasText("主屏幕") {
		t.Fatalf("expected localized '主屏幕' inside 'MyDesk HUD Display' selector (box=%v)", okDispBox)
	}
	if dispBox.W < 100 {
		t.Fatalf("expected unclipped HUD display selector box width >= 100px, got W=%.1f", dispBox.W)
	}

	// 5. Verify Device-ID-only normalization in New Connection -> MyDesk (leaving Host IP blank!)
	cfgOnlyID := map[string]any{
		"host":      "",
		"port":      21119,
		"device_id": "619402835 / SubNet#149",
	}
	normalizeMyDeskDialogSnapshot(app, cfgOnlyID)
	if cfgOnlyID["host"] != "lan" || cfgOnlyID["device_id"] != "619-402-835" || cfgOnlyID["password"] != "SubNet#149" {
		t.Fatalf("normalizeMyDeskDialogSnapshot failed on Device-ID-only paste: %+v", cfgOnlyID)
	}
}
