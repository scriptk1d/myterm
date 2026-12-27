// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file i18n_v234_topology.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for the Unified
 *        Network Topology Studio (Relay, WireGuard Mesh, Bastion & Multi-Hop Chains).
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"topo.tab_title":        {"网络拓扑图", "網路拓撲圖", "Network Topology", "ネットワークトポロジ"},
		"topo.entry_btn":        {"网络拓扑图", "網路拓撲圖", "Topology", "トポロジ図"},
				"topo.kind.local_host":     {"本机工作台", "本機工作台", "Local Workbench", "ローカルワークベンチ"},
		"topo.kind.local_listener": {"本地监听服务", "本機監聽服務", "Local Listener", "ローカルリスナー"},
		"topo.kind.wg_server":      {"WireGuard 服务端", "WireGuard 伺服器", "WireGuard Server", "WireGuard サーバー"},
		"topo.kind.wg_client":      {"WireGuard 客户端隧道", "WireGuard 用戶端隧道", "WireGuard Client Tunnel", "WireGuard クライアント"},
		"topo.kind.mydesk_relay":   {"MyDesk 中继节点", "MyDesk 中繼節點", "MyDesk Relay Hub", "MyDesk リレーハブ"},
		"topo.kind.mydesk_host":    {"MyDesk 被控端", "MyDesk 被控端", "MyDesk Host", "MyDesk ホスト"},
		"topo.kind.cf_tunnel":      {"Cloudflare 穿透隧道", "Cloudflare 穿透通道", "Cloudflare Tunnel", "Cloudflare トンネル"},
		"topo.kind.ssh_jump":       {"SSH 跳板节点", "SSH 跳板節點", "SSH Jump Host", "SSH ジャンプホスト"},
		"topo.kind.chain_hop":      {"转发链跳点", "轉發鏈跳點", "Forwarding Chain Hop", "転送チェーンホップ"},
		"topo.kind.relay_rule":     {"端口转发规则", "埠轉發規則", "Port Forward Rule", "ポート転送ルール"},
		"topo.kind.wg_peer":        {"WireGuard 租户节点", "WireGuard 租戶節點", "WireGuard Peer", "WireGuard ピア"},
		"topo.kind.session":        {"活动会话目标", "活動工作階段目標", "Active Session Target", "アクティブセッション"},
		"topo.kind.bookmark":       {"已保存目标主机", "已儲存目標主機", "Saved Target Host", "保存済みターゲット"},
		"topo.open_main_btn":    {"打开视图", "開啟視圖", "Open View", "ビューを開く"},
		"topo.toolkit_desc":     {"在主视图展开交互式四列拓扑图，统一查看与切换中继、WireGuard 组网及多级跳板链路。", "在主視圖展開互動式四列拓撲圖，統一檢視與切換中繼、WireGuard 組網及多級跳板鏈路。", "Expand interactive 4-column topology in Main View to inspect and switch across Relay, WireGuard Mesh, and Bastion chains.", "メインビューで4列トポロジを展開し、中継・WireGuard・多段踏み台を切り替えて確認します。"},
		"topo.title":            {"统一网络拓扑视图", "統一網路拓撲視圖", "Unified Network Topology", "統合ネットワークトポロジ"},
		"topo.subtitle":         {"中继 · 组网 · 跳板 · 目标会话", "中繼 · 組網 · 跳板 · 目標會話", "Relay · Mesh · Bastion · Targets", "中継 · メッシュ · 踏み台 · 接続先"},
		"topo.scope_all":        {"全局全景", "全域全景", "All Fabric", "全体表示"},
		"topo.scope_wireguard":  {"WireGuard 组网", "WireGuard 組網", "WireGuard Mesh", "WireGuard メッシュ"},
		"topo.scope_bastion":    {"跳板与转发链", "跳板與轉發鏈", "Bastion & Chains", "踏み台と転送チェーン"},
		"topo.scope_relay":      {"MyDesk 中继与穿透", "MyDesk 中繼與穿透", "MyDesk Relay & Tunnel", "MyDesk 中継と透過"},
		"topo.filter_active":    {"仅看活跃", "僅看活躍", "Active Only", "稼働中のみ"},
		"topo.filter_saved":     {"含已保存配置", "含已儲存設定", "Include Saved", "保存済みを含む"},
		"topo.search_ph":        {"筛选节点名称、地址或协议...", "篩選節點名稱、位址或協定...", "Filter node name, address, or protocol...", "ノード名・アドレス・プロトコルを検索..."},
		"topo.refresh":          {"刷新状态", "重新整理狀態", "Refresh", "更新"},
		"topo.col0_title":       {"0 · 本机与本地监听", "0 · 本機與本地監聽", "0 · Local Host & Listeners", "0 · ローカルホストと待受"},
		"topo.col1_title":       {"1 · 组网与中继枢纽", "1 · 組網與中繼樞紐", "1 · Mesh & Relay Fabrics", "1 · メッシュと中継ハブ"},
		"topo.col2_title":       {"2 · 跳板与多级转发链", "2 · 跳板與多級轉發鏈", "2 · Bastion & Multi-Hop", "2 · 踏み台と多段転送"},
		"topo.col3_title":       {"3 · 目标主机与租户", "3 · 目標主機與租戶", "3 · Targets & Mesh Peers", "3 · 接続先とテナント"},
		"topo.status_online":    {"在线 / 运行中", "在線 / 執行中", "Online / Running", "オンライン / 稼働中"},
		"topo.status_idle":      {"空闲 / 待命", "閒置 / 待命", "Idle / Standby", "待機中"},
		"topo.status_error":     {"异常 / 离线", "異常 / 離線", "Error / Offline", "エラー / オフライン"},
		"topo.status_saved":     {"已保存 (未启动)", "已儲存 (未啟動)", "Saved (Stopped)", "保存済み (停止中)"},
		"topo.scope_app_badge":  {"myterm 作用域", "myterm 作用域", "App-Scoped", "アプリ内"},
		"topo.scope_tun_badge":  {"系统 TUN", "系統 TUN", "OS TUN", "システム TUN"},
		"topo.p2p_badge":        {"P2P 直连", "P2P 直連", "P2P Direct", "P2P 直接"},
		"topo.relay_badge":      {"E2EE 中继", "E2EE 中繼", "E2EE Relay", "E2EE 中継"},
		"topo.inspector_title":  {"节点详情检查器", "節點詳情檢查器", "Node Inspector", "ノード詳細"},
		"topo.inspector_empty":  {"点击画布中的任意节点查看详情与快捷操作", "點擊畫布中的任意節點檢視詳情與快捷操作", "Click any node on the canvas to inspect details and quick actions", "キャンバス上のノードをクリックして詳細と操作を表示"},
		"topo.field_type":       {"类型", "類型", "Type", "種別"},
		"topo.field_status":     {"状态", "狀態", "Status", "状態"},
		"topo.field_addr":       {"地址 / 端点", "位址 / 端點", "Address / Endpoint", "アドレス / エンドポイント"},
		"topo.field_scope":      {"作用域 / 协议", "作用域 / 協定", "Scope / Protocol", "スコープ / プロトコル"},
		"topo.field_latency":    {"握手 / RTT", "握手 / RTT", "Handshake / RTT", "ハンドシェイク / RTT"},
		"topo.field_traffic":    {"流量 (TX / RX)", "流量 (TX / RX)", "Traffic (TX / RX)", "通信量 (TX / RX)"},
		"topo.field_path":       {"上下游路径", "上下游路徑", "Upstream / Downstream", "経路"},
		"topo.act_start":        {"启动", "啟動", "Start", "起動"},
		"topo.act_stop":         {"停止", "停止", "Stop", "停止"},
		"topo.act_connect":      {"连接", "連線", "Connect", "接続"},
		"topo.act_disconnect":   {"断开", "斷開", "Disconnect", "切断"},
		"topo.act_copy_conf":    {"复制 .conf", "複製 .conf", "Copy .conf", ".conf をコピー"},
		"topo.act_new_wg_jump":  {"以此隧道新建跳板连接", "以此隧道新建跳板連線", "New Bastion Conn via Tunnel", "このトンネル経由で接続"},
		"topo.act_open_wg":      {"打开组网控制台", "開啟組網控制台", "Open WireGuard Studio", "WireGuard コンソールを開く"},
		"topo.act_probe_relay":  {"立即探测 RTT / P2P", "立即探測 RTT / P2P", "Probe RTT / P2P", "RTT / P2P を診断"},
		"topo.act_open_relay":   {"打开中继管理", "開啟中繼管理", "Open Relay Manager", "中継管理を開く"},
		"topo.act_open_tunnels": {"打开转发链面板", "開啟轉發鏈面板", "Open Tunnels Panel", "転送パネルを開く"},
		"topo.act_connect_bm":   {"立即连接目标会话", "立即連線目標會話", "Connect Target Session", "接続先を開く"},
		"topo.act_close":        {"关闭检查器", "關閉檢查器", "Close Inspector", "閉じる"},
		"topo.empty_title":      {"当前视图暂无匹配的网络节点", "目前視圖暫無匹配的網路節點", "No matching network nodes in this view", "このビューに該当するノードはありません"},
		"topo.empty_hint":       {"您可以配置 WireGuard 组网、添加 MyDesk 公网中继或创建多级跳板转发链，所有连接关系将自动汇总到本拓扑图中。", "您可以設定 WireGuard 組網、新增 MyDesk 公網中繼或建立多級跳板轉發鏈，所有連線關係將自動彙總到本拓撲圖中。", "Configure WireGuard Mesh, add a MyDesk Relay, or create a multi-hop forwarding chain to visualize your full topology here.", "WireGuard メッシュ、MyDesk 中継、または多段転送チェーンを設定すると、ここに統合表示されます。"},
		"topo.empty_btn_wg":     {"+ 配置 WireGuard 组网", "+ 設定 WireGuard 組網", "+ Configure WireGuard", "+ WireGuard を設定"},
		"topo.empty_btn_chain":  {"+ 新建多级跳板链", "+ 新建多級跳板鏈", "+ New Multi-Hop Chain", "+ 多段転送チェーン作成"},
		"topo.empty_btn_relay":  {"+ 添加 MyDesk 中继", "+ 新增 MyDesk 中繼", "+ Add MyDesk Relay", "+ MyDesk 中継を追加"},
		"topo.legend_active":    {"实时活跃链路", "即時活躍鏈路", "Active Live Link", "稼働中リンク"},
		"topo.legend_saved":     {"已保存配置路径", "已儲存設定路徑", "Configured Route", "設定済み経路"},
		"topo.nodes_count":      {"%d 节点 · %d 链路", "%d 節點 · %d 鏈路", "%d nodes · %d links", "%d ノード · %d リンク"},
		"topo.local_root":       {"本机工作台 (myterm)", "本機工作台 (myterm)", "Local Workbench (myterm)", "ローカルワークベンチ (myterm)"},
		"topo.node_list_title":  {"节点列表", "節點列表", "Node List", "ノード一覧"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
