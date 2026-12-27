// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v235_remotetopo.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for Discussion #33:
 *        SSH Remote Host Live NIC, Route-Gateway & Connection Topology + Scoped Packet Capture.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		// Entry points & tab metadata
		"panel.packet":          {"抓包分析器", "封包分析器", "Packet Analyzer", "パケット解析"},
		"rtopo.ctx_inspect":     {"查看节点详情", "檢視節點詳情", "Inspect Node Details", "ノード詳細を表示"},
		"rtopo.ctx_expand":      {"展开子节点", "展開子節點", "Expand Children", "子ノードを展開"},
		"rtopo.ctx_collapse":    {"折叠子节点", "折疊子節點", "Collapse Children", "子ノードを折りたたむ"},
		"rtopo.ctx_focus_nic":   {"聚焦此网卡", "聚焦此網卡", "Focus This NIC", "この NIC にフォーカス"},
		"rtopo.ctx_focus_peer":  {"聚焦此对端 IP", "聚焦此對端 IP", "Focus This Peer IP", "この接続先 IP にフォーカス"},
		"rtopo.ctx_focus_listen":{"仅看监听端口", "僅看監聽埠", "Focus Listening Ports", "リッスンポートのみ表示"},
		"rtopo.ctx_capture":     {"对此节点抓包", "對此節點抓包", "Capture This Node", "このノードをキャプチャ"},
		"rtopo.ctx_open_float":  {"在悬浮抓包窗口中打开", "在懸浮抓包視窗中開啟", "Open in Floating Packet Window", "フローティングパケット画面で開く"},
		"rtopo.ctx_copy_addr":   {"复制地址 / 标识", "複製位址 / 識別", "Copy Address / ID", "アドレス / ID をコピー"},
		"rtopo.ctx_reset_pos":   {"重置此节点位置", "重設此節點位置", "Reset Node Position", "ノード位置をリセット"},
		"rtopo.legend_gw":       {"路由网关/跳点", "路由閘道/跳點", "Gateway / Hop", "ゲートウェイ"},
		"rtopo.legend_out":      {"对外", "對外", "Outbound", "送信"},
		"rtopo.legend_in":       {"入站", "入站", "Inbound", "受信"},
		"rtopo.legend_listen":   {"监听", "監聽", "Listening", "待受"},
		"rtopo.view_menu":       {"视图", "檢視", "View", "表示"},
		"rtopo.pan_hint":        {"拖拽空白平移 · 拖拽节点调整 · Ctrl+滚轮缩放画布", "拖曳空白平移 · 拖曳節點調整 · Ctrl+滾輪縮放畫布", "Drag canvas to pan · Drag nodes · Ctrl+Wheel to zoom", "空白ドラッグで移動 · ノード移動 · Ctrl+ホイールで拡大縮小"},
		"rtopo.tab_title":       {"远端网络拓扑", "遠端網路拓撲", "Remote Host Topology", "リモートホストトポロジー"},
		"rtopo.title":           {"远端网卡与路由拓扑", "遠端網卡與路由拓撲", "Remote NIC & Route Topology", "リモート NIC・ルートトポロジー"},
		"rtopo.subtitle":        {"远端 SSH 实时网卡、网关路由与连接抓包", "遠端 SSH 即時網卡、閘道路由與連線封包擷取", "Live SSH NICs, Gateways, Connections & Capture", "SSH リモート NIC・ゲートウェイ・接続トポロジー"},
		"rtopo.menu_item":       {"远端主机网卡与路由拓扑", "遠端主機網卡與路由拓撲", "Remote Host NIC & Route Topology", "リモートホスト NIC・ルートトポロジー"},
		"rtopo.toolbar_tip":     {"打开远端网卡与路由拓扑", "開啟遠端網卡與路由拓撲", "Open Remote Host NIC & Route Topology", "リモート NIC・ルートトポロジーを開く"},

		// Header controls & polling
		"rtopo.auto_poll_5s":    {"5s 采集", "5s 採集", "5s Poll", "5秒更新"},
		"rtopo.auto_poll_off":   {"手动刷新", "手動重新整理", "Manual", "手動"},
		"rtopo.refresh":         {"刷新", "重新整理", "Refresh", "更新"},
		"rtopo.host_disconnected": {"未连接 SSH", "未連線 SSH", "No SSH Session", "SSH 未接続"},
		"rtopo.partial_telemetry": {"部分数据 (回退采集)", "部分資料 (回退採集)", "Partial telemetry (fallback)", "一部データ (フォールバック)"},
		"rtopo.target_host":     {"目标主机", "目標主機", "Target Host", "対象ホスト"},

		// Filter bar & direction chips
		"rtopo.dir_all":         {"全部", "全部", "All", "すべて"},
		"rtopo.dir_outbound":    {"对外", "對外", "Outbound", "送信"},
		"rtopo.dir_inbound":     {"入站", "入站", "Inbound", "受信"},
		"rtopo.dir_listening":   {"监听", "監聽", "Listening", "待受"},
		"rtopo.expand_all":      {"展开全部", "展開全部", "Expand All", "すべて展開"},
		"rtopo.collapse_gw":     {"折叠到网关", "折疊到閘道", "Collapse to GW", "GW まで折畳"},
		"rtopo.collapse_nic":    {"折叠到网卡", "折疊到網卡", "Collapse to NIC", "NIC まで折畳"},
		"rtopo.proto_all":       {"全部协议", "全部協定", "All Protocols", "全プロトコル"},
		"rtopo.search_ph":       {"搜索网卡 / 网关 / IP / 端口...", "搜尋網卡 / 閘道 / IP / 連接埠...", "Search NIC, gateway, IP, port...", "NIC / GW / IP / ポート検索..."},
		"rtopo.drawer_toggle":   {"抓包分析器", "封包分析器", "Packet Analyzer", "パケット解析"},

		// Canvas column headers & floating stats
		"rtopo.col_host":        {"0 · 远端主机", "0 · 遠端主機", "0 · Remote Host", "0 · リモートホスト"},
		"rtopo.col_nic":         {"1 · 物理/虚拟网卡", "1 · 實體/虛擬網卡", "1 · Network Interfaces", "1 · ネットワーク I/F"},
		"rtopo.col_hop":         {"2 · 网关 / 跳点 / 监听", "2 · 閘道 / 跳點 / 監聽", "2 · Gateways & Listeners", "2 · GW / ホップ / 待受"},
		"rtopo.col_peer":        {"3 · 对端远程 IP", "3 · 對端遠端 IP", "3 · Remote Peer IPs", "3 · リモート対向 IP"},
		"rtopo.stat_nics":       {"网卡", "網卡", "NICs", "NIC"},
		"rtopo.stat_hops":       {"网关/跳点", "閘道/跳點", "Gateways/Hops", "GW/ホップ"},
		"rtopo.stat_conns":      {"活跃连接", "活躍連線", "Active Conns", "アクティブ接続"},
		"rtopo.stat_listeners":  {"监听", "監聽", "Listeners", "待受"},
		"rtopo.fit_canvas":      {"适应画布", "適應畫布", "Fit", "全体表示"},
		"rtopo.reset_layout":    {"重置布局", "重設版面", "Reset", "リセット"},

		// Capture capability status badges
		"rtopo.cap_direct_root": {"可直接抓包 (root)", "可直接擷取 (root)", "Capture Ready (root)", "キャプチャ可 (root)"},
		"rtopo.cap_direct_cap":  {"可直接抓包 (cap_net_raw)", "可直接擷取 (cap_net_raw)", "Capture Ready (cap_net_raw)", "キャプチャ可 (cap_net_raw)"},
		"rtopo.cap_direct_sudo": {"可直接抓包 (免密 sudo)", "可直接擷取 (免密 sudo)", "Capture Ready (NOPASSWD)", "キャプチャ可 (sudo 不要)"},
		"rtopo.cap_needs_sudo":  {"需 sudo 提权", "需 sudo 提權", "Needs sudo", "sudo 権限が必要"},
		"rtopo.cap_no_tool":     {"未安装 tcpdump", "未安裝 tcpdump", "tcpdump Missing", "tcpdump 未導入"},
		"rtopo.cap_no_sudo":     {"无 sudo 提权途径", "無 sudo 提權途徑", "No sudo Available", "sudo 不可"},
		"rtopo.cap_no_privs":    {"受限环境不可抓包", "受限環境不可擷取", "Capture Blocked (NoPrivs)", "権限昇格不可"},

		// Node Inspector
		"rtopo.inspector_title": {"节点详情检查器", "節點詳情檢查器", "Node Inspector", "ノード詳細"},
		"rtopo.inspector_empty": {"点击拓扑图中的主机、网卡、网关、监听端口或对端 IP 查看路由与连接详情，并支持一键作用域抓包。", "點擊拓撲圖中的主機、網卡、閘道、監聽連接埠或對端 IP 檢視路由與連線詳情，並支援一鍵作用域擷取。", "Select any host, NIC, gateway, listener, or remote IP to inspect routes and launch scoped packet capture.", "ホスト・NIC・GW・待受・対向 IP を選択してルート詳細やスコープ指定キャプチャを実行できます。"},
		"rtopo.kind_host":       {"远端主机", "遠端主機", "Remote Host", "リモートホスト"},
		"rtopo.kind_nic":        {"网络接口", "網路介面", "Interface", "ネットワーク I/F"},
		"rtopo.kind_gateway":    {"路由网关", "路由閘道", "Route Gateway", "ゲートウェイ"},
		"rtopo.kind_onlink":     {"直连网段", "直連網段", "Direct On-Link", "直接リンク"},
		"rtopo.kind_wg_tunnel":  {"WireGuard 隧道", "WireGuard 隧道", "WG Tunnel", "WG トンネル"},
		"rtopo.kind_bridge":     {"网桥子网", "橋接子網", "Bridge Subnet", "ブリッジ"},
		"rtopo.kind_listener":   {"监听端口", "監聽連接埠", "Listener", "待受ポート"},
		"rtopo.kind_peer":       {"对端节点", "對端節點", "Remote Peer", "リモート対向"},

		// Inspector KV fields
		"rtopo.kv_out_nic":      {"所属出站网卡", "所屬出站網卡", "Outgoing NIC", "出力 NIC"},
		"rtopo.kv_hop_type":     {"下一跳类型", "下一跳類型", "Next-Hop Type", "ネクストホップ"},
		"rtopo.kv_gateway_ip":   {"网关地址", "閘道位址", "Gateway IP", "ゲートウェイ IP"},
		"rtopo.kv_arp_mac":      {"ARP MAC", "ARP MAC", "ARP MAC", "ARP MAC"},
		"rtopo.kv_peers_cnt":    {"关联连接", "關聯連線", "Connected Peers", "関連接続"},
		"rtopo.kv_nic_state":    {"接口状态", "介面狀態", "Link State", "リンク状態"},
		"rtopo.kv_nic_type":     {"接口类型", "介面類型", "Interface Type", "インターフェース種別"},
		"rtopo.kv_nic_mac":      {"硬件 MAC", "硬體 MAC", "Hardware MAC", "MAC アドレス"},
		"rtopo.kv_nic_mtu":      {"MTU", "MTU", "MTU", "MTU"},
		"rtopo.kv_nic_ip":       {"接口 IP", "介面 IP", "Interface IP", "インターフェース IP"},
		"rtopo.kv_traffic":      {"实时吞吐", "即時吞吐", "Throughput", "スループット"},
		"rtopo.kv_bind_addr":    {"监听绑定", "監聽繫結", "Bind Address", "バインド"},
		"rtopo.kv_exposure":     {"暴露范围", "暴露範圍", "Exposure", "公開範囲"},
		"rtopo.kv_process":      {"所属进程", "所屬處理程序", "Process / PID", "プロセス / PID"},
		"rtopo.kv_peer_ip":      {"对端 IP", "對端 IP", "Remote IP", "対向 IP"},
		"rtopo.kv_direction":    {"流量方向", "流量方向", "Direction", "方向"},
		"rtopo.kv_route_cmd":    {"匹配路由条目 (ip -j route)", "匹配路由項目 (ip -j route)", "Matched Route (ip -j route)", "一致ルート (ip -j route)"},
		"rtopo.kv_related_ips":  {"关联远端节点", "關聯遠端節點", "Related Endpoints", "関連エンドポイント"},
		"rtopo.kv_ssh_guard":    {"SSH 防回环保护 (默认开启)", "SSH 防迴環保護 (預設開啟)", "SSH Loopback Guard (Default ON)", "SSH ループバック防止 (既定 ON)"},

		// Exposure labels
		"rtopo.exp_public":      {"公网全接口 (0.0.0.0 / ::)", "公網全介面 (0.0.0.0 / ::)", "All Interfaces (Public)", "全インターフェース (公開)"},
		"rtopo.exp_lan":         {"内网/指定接口", "內網/指定介面", "Specific Interface / LAN", "特定 I/F・LAN"},
		"rtopo.exp_loopback":    {"仅本机回环 (127.0.0.1)", "僅本機迴環 (127.0.0.1)", "Loopback Only", "ループバック限定"},

		// Focus mode buttons & floating tab labels
		"rtopo.focus_section":   {"视图聚焦", "檢視聚焦", "View Focus", "表示フォーカス"},
		"tab.float_window":      {"悬浮为独立窗口", "懸浮為獨立視窗", "Float as Window", "フローティング表示"},
		"tab.dock_back":         {"停靠回主标签栏", "停靠回主分頁列", "Dock Back to Tab Bar", "タブバーに戻す"},
		"float.unfloat_btn":     {"取消悬浮", "取消懸浮", "Unfloat", "固定に戻す"},
		"netdiag.title_local":   {"本机抓包与协议分析", "本機封包擷取與協定分析", "Local Packet & Protocol Analyzer", "ローカルパケット解析"},
		"netdiag.lbl_target_any": {"抓包目标主机", "擷取目標主機", "Capture Target", "キャプチャ対象"},
		"rtopo.title_local":     {"本机网络拓扑", "本機網路拓撲", "Local Network Topology", "ローカルネットワークトポロジ"},
		"rtopo.subtitle_local":  {"本机实时网卡、网关路由与连接抓包", "本機即時網卡、閘道路由與連線擷取", "Local Host Live NICs, Gateway Routes & Socket Connections", "ローカルホストのNIC・ルート・接続トポロジ"},
		"topo.mode_host":        {"主机与网卡", "主機與網卡", "Host & NICs", "ホスト・NIC"},
		"topo.mode_fabric":      {"隧道与组网", "隧道與組網", "Tunnels & Mesh", "トンネル・メッシュ"},
		"netdiag.close_save_title":   {"保存已抓取的报文？", "儲存已擷取的封包？", "Save Captured Packets?", "キャプチャ済みパケットを保存しますか？"},
		"netdiag.close_save_desc":    {"抓包已停止，当前缓存了 %d 条尚未保存的报文。关闭前是否导出为 .pcap 文件？", "擷取已停止，目前快取了 %d 筆尚未儲存的封包。關閉前是否匯出為 .pcap 檔案？", "Capture has stopped with %d unsaved packet(s). Export as a .pcap file before closing?", "キャプチャを停止しました。未保存のパケットが %d 件あります。閉じる前に .pcap で保存しますか？"},
		"netdiag.close_save_btn":     {"保存 .pcap 并关闭", "儲存 .pcap 並關閉", "Save .pcap & Close", ".pcap を保存して閉じる"},
		"netdiag.close_discard_btn":  {"丢弃并关闭", "捨棄並關閉", "Discard & Close", "破棄して閉じる"},
		"netdiag.win_pktmon_notice":  {"提示：远端 Windows 未安装 Wireshark/dumpcap 时将回退至 pktmon，无法在源端排除 SSH 自身流量（仅本地过滤显示），建议安装 Wireshark 以获得完整 BPF 与二进制 PCAP。", "提示：遠端 Windows 未安裝 Wireshark/dumpcap 時將回退至 pktmon，無法在源端排除 SSH 自身流量（僅本地過濾顯示），建議安裝 Wireshark 以獲得完整 BPF 與二進位 PCAP。", "Note: Without Wireshark/dumpcap on remote Windows, pktmon fallback cannot exclude self-SSH traffic at the source (filtered client-side only). Install Wireshark for full BPF & binary PCAP.", "注：リモート Windows に Wireshark/dumpcap がない場合、pktmon は送信元で SSH 自身の通信を除外できません（クライアント側のみフィルタ）。完全な BPF/PCAP には Wireshark を推奨します。"},
		"float.os_win_btn":           {"独立窗口", "獨立視窗", "OS Window", "独立ウィンドウ"},
		"float.os_win_menu":          {"分离为独立系统窗口", "分離為獨立系統視窗", "Detach to Independent OS Window", "独立したOSウィンドウに分離"},
		"float.os_win_badge":         {"独立系统窗口", "獨立系統視窗", "Independent OS Window", "独立OSウィンドウ"},
		"float.os_pin_btn":           {"置顶", "置頂", "Always on Top", "最前面固定"},
		"float.os_float_back":        {"浮回主窗", "浮回主視窗", "Float in Main", "メイン内に浮遊"},
		"float.os_dock_back":         {"收回主窗口", "收回主視窗", "Dock to Main", "メインに戻す"},
		"float.os_focus_btn":         {"聚焦独立窗口", "聚焦獨立視窗", "Focus OS Window", "OSウィンドウを表示"},
		"tab.os_detached_notice":     {"该标签页已分离为独立系统窗口，可自由拖至副屏工作", "該分頁已分離為獨立系統視窗，可自由拖至副螢幕工作", "This tab is running in an independent OS window across your desktop", "このタブは独立したOSウィンドウで表示されています"},
		"netdiag.preset_fmt":         {"预设: %s", "預設: %s", "Preset: %s", "プリセット: %s"},
		"tab.floating_notice":   {"该标签页正在悬浮窗口中运行", "該分頁正在懸浮視窗中執行", "This tab is currently running in a floating window", "このタブはフローティングウィンドウで表示中です"},
		"rtopo.focus_nic":       {"仅看此网卡", "僅看此網卡", "Focus NIC", "この NIC のみ"},
		"rtopo.focus_listening": {"仅看监听端口", "僅看監聽連接埠", "Listeners Only", "待受のみ表示"},
		"rtopo.focus_peer":      {"聚焦单 IP", "聚焦單 IP", "Focus Peer IP", "単一 IP フォーカス"},
		"rtopo.focus_clear":     {"清除聚焦", "清除聚焦", "Clear Focus", "フォーカス解除"},

		// Inspector capture actions
		"rtopo.btn_capture_scope": {"抓取经由 %s 的流量", "擷取經由 %s 的流量", "Capture Traffic via %s", "%s 経由のトラフィックをキャプチャ"},
		"rtopo.btn_capture_node":  {"抓取 %s 流量", "擷取 %s 流量", "Capture %s Traffic", "%s のトラフィックをキャプチャ"},
		"rtopo.btn_capture_start": {"启动作用域抓包", "啟動作用域擷取", "Start Scoped Capture", "スコープ指定キャプチャ開始"},
		"rtopo.btn_copy_cmd":      {"复制命令", "複製指令", "Copy Command", "コマンドコピー"},
		"rtopo.btn_open_full_pcap": {"独立分析器", "獨立分析器", "Full Analyzer", "詳細解析器"},
		"rtopo.copied_cmd":        {"已复制 tcpdump 命令到剪贴板", "已複製 tcpdump 指令到剪貼簿", "Copied tcpdump command to clipboard", "tcpdump コマンドをコピーしました"},

		// Bottom Packet Capture Drawer
		"rtopo.drawer_title":    {"MyTerm 抓包分析器 (SSH 管道实时流)", "MyTerm 封包分析器 (SSH 管道即時流)", "MyTerm Packet Analyzer (Live SSH Pipe)", "MyTerm パケット解析 (SSH リアルタイム)"},
		"rtopo.status_idle":     {"待机", "待機", "Idle", "待機中"},
		"rtopo.status_live":     {"实时抓包中", "即時擷取中", "Capturing", "キャプチャ中"},
		"rtopo.status_paused":   {"已暂停显示", "已暫停顯示", "Paused", "一時停止"},
		"rtopo.btn_pause":       {"暂停", "暫停", "Pause", "一時停止"},
		"rtopo.btn_resume":      {"继续", "繼續", "Resume", "再開"},
		"rtopo.btn_clear":       {"清空", "清空", "Clear", "クリア"},
		"rtopo.btn_export_pcap": {"导出 PCAP", "匯出 PCAP", "Export PCAP", "PCAP 書出"},
		"rtopo.btn_stop":        {"停止抓包", "停止擷取", "Stop", "停止"},
		"rtopo.dissector_title": {"报文协议解析 & Hex 视图", "封包協定解析 & Hex 檢視", "Protocol Dissector & Hex", "プロトコル解析 & Hex"},
		"rtopo.dissector_empty": {"点击左侧捕获报文行，查看 L2-L7 协议层级解析与十六进制原始字节。", "點擊左側擷取封包列，檢視 L2-L7 協定層級解析與十六進位原始位元組。", "Select a captured packet to inspect L2-L7 protocol layers and raw hex bytes.", "パケットを選択して L2-L7 解析と Hex ダンプを表示します。"},
		"rtopo.drawer_empty":    {"尚未启动抓包。在画布中选中任意网卡、网关、监听端口或对端 IP，然后点击右侧「启动作用域抓包」。", "尚未啟動擷取。在畫布中選取任意網卡、閘道、監聽連接埠或對端 IP，然後點擊右側「啟動作用域擷取」。", "No capture running. Select any NIC, gateway, listener, or peer IP and click Start Scoped Capture.", "キャプチャ未実行。NIC・GW・待受・対向 IP を選択し、右のキャプチャ開始をクリックしてください。"},
		"rtopo.pcap_exported":   {"已导出 PCAP 文件: %s", "已匯出 PCAP 檔案: %s", "Exported PCAP file: %s", "PCAP を書き出しました: %s"},

		// Elevation Modal (sudo / setcap)
		"rtopo.elev_title":      {"需要远端抓包提权", "需要遠端擷取提權", "Remote Packet Capture Elevation Required", "リモートキャプチャの権限昇格が必要"},
		"rtopo.elev_subtitle":   {"当前 SSH 用户 (%s) 无 CAP_NET_RAW 抓包权限，且 sudo 需认证。", "目前 SSH 使用者 (%s) 無 CAP_NET_RAW 擷取權限，且 sudo 需驗證。", "Current SSH user (%s) lacks CAP_NET_RAW and sudo requires authentication.", "現在の SSH ユーザー (%s) には CAP_NET_RAW がなく sudo 認証が必要です。"},
		"rtopo.elev_opt_sudo":   {"单次 sudo 提权抓包", "單次 sudo 提權擷取", "One-Shot sudo Capture", "単発 sudo キャプチャ"},
		"rtopo.elev_opt_sudo_desc": {"仅本次抓包通过内存 stdin 传递密码给 sudo -S，密码不落盘、不回显。", "僅本次擷取透過記憶體 stdin 傳遞密碼給 sudo -S，密碼不落碟、不回顯。", "Pipes password once via memory stdin to sudo -S; never written to disk or shell history.", "今回のみメモリ stdin 経由で sudo -S に渡し、ディスクや履歴に保存しません。"},
		"rtopo.elev_opt_setcap": {"授予最小权限 (推荐 · setcap)", "授予最小權限 (推薦 · setcap)", "Grant Least-Privilege Capabilities (Recommended · setcap)", "最小権限を付与 (推奨 · setcap)"},
		"rtopo.elev_opt_setcap_desc": {"为 tcpdump 授予 cap_net_raw,cap_net_admin=eip，后续同主机抓包无需再输密码。", "為 tcpdump 授予 cap_net_raw,cap_net_admin=eip，後續同主機擷取無需再輸密碼。", "Grants cap_net_raw,cap_net_admin=eip to tcpdump so future captures run without root.", "tcpdump に cap_net_raw,cap_net_admin=eip を付与し、以降はパスワード不要で実行します。"},
		"rtopo.elev_pass_lbl":   {"远端 sudo 密码", "遠端 sudo 密碼", "Remote sudo Password", "リモート sudo パスワード"},
		"rtopo.elev_pass_ph":    {"输入远端用户密码 (仅内存传递)", "輸入遠端使用者密碼 (僅記憶體傳遞)", "Enter remote sudo password (memory-only)", "sudo パスワードを入力 (メモリのみ)"},
		"rtopo.elev_cmd_preview": {"待执行命令预览 (已自动附加 SSH 防回环排除规则)", "待執行指令預覽 (已自動附加 SSH 防迴環排除規則)", "Command Preview (SSH loopback guard auto-appended)", "実行コマンドプレビュー (SSH ループバック防止を自動付与)"},
		"rtopo.elev_cancel":     {"取消", "取消", "Cancel", "キャンセル"},
		"rtopo.elev_confirm":    {"授权并启动抓包", "授權並啟動擷取", "Authorize & Start Capture", "認証してキャプチャ開始"},
		"rtopo.elev_err_empty":  {"请输入 sudo 密码以继续。", "請輸入 sudo 密碼以繼續。", "Please enter the sudo password to continue.", "続行するには sudo パスワードを入力してください。"},
		"rtopo.elev_err_not_sudoer": {"当前账户不在 sudoers 中，无法通过 sudo 提权。拓扑只读视图仍可正常使用。", "目前帳戶不在 sudoers 中，無法透過 sudo 提權。拓撲唯讀檢視仍可正常使用。", "Account is not in sudoers. Sudo elevation is unavailable; read-only topology remains active.", "このアカウントは sudoers に含まれていません。トポロジー表示のみ利用可能です。"},
		"rtopo.elev_setcap_fallback": {"远端文件系统不支持 setcap，已自动回退为单次 sudo 抓包", "遠端檔案系統不支援 setcap，已自動回退為單次 sudo 擷取", "setcap unsupported on remote FS; fell back to one-shot sudo capture", "リモート FS が setcap 非対応のため単発 sudo へ自動切替しました"},

		// Unsupported Diagnostic Modal
		"rtopo.unsup_title":     {"当前远端环境不支持实时抓包", "目前遠端環境不支援即時擷取", "Live Packet Capture Unavailable on Remote Host", "リモート環境でキャプチャを利用できません"},
		"rtopo.unsup_no_tool":   {"远端主机未检测到 tcpdump 二进制文件。网卡、路由与连接拓扑仍可正常只读浏览。", "遠端主機未偵測到 tcpdump 二進位檔。網卡、路由與連線拓撲仍可正常唯讀瀏覽。", "tcpdump was not found on the remote host. Read-only NIC, route, and connection topology remains available.", "リモートホストに tcpdump が見つかりません。トポロジーの閲覧は引き続き可能です。"},
		"rtopo.unsup_no_sudo":   {"当前非 root 账户无 CAP_NET_RAW 能力，且远端主机未安装 sudo 或无提权途径。", "目前非 root 帳戶無 CAP_NET_RAW 能力，且遠端主機未安裝 sudo 或無提權途徑。", "Non-root user lacks CAP_NET_RAW and sudo is not installed on the remote host.", "非 root ユーザーに CAP_NET_RAW がなく、sudo も利用できません。"},
		"rtopo.unsup_no_privs":  {"远端运行环境开启了 NoNewPrivs / 受限容器沙箱或当前账户不在 sudoers 中，无法提权启动 tcpdump。", "遠端執行環境開啟了 NoNewPrivs / 受限容器沙盒或目前帳戶不在 sudoers 中，無法提權啟動 tcpdump。", "Remote environment enforces NoNewPrivs / restricted sandbox or user is not in sudoers.", "NoNewPrivs 制限または sudoers 外のため権限昇格できません。"},
		"rtopo.unsup_install_lbl": {"建议安装 / 修复命令", "建議安裝 / 修復指令", "Suggested Install / Remediation Command", "推奨インストール / 修正コマンド"},
		"rtopo.unsup_copy_hint": {"复制安装命令", "複製安裝指令", "Copy Command", "コマンドをコピー"},
		"rtopo.unsup_recheck":   {"重新检测", "重新偵測", "Re-check", "再検出"},
		"rtopo.unsup_close":     {"知道了 (继续只读浏览)", "知道了 (繼續唯讀瀏覽)", "Close (Keep Read-Only View)", "閉じる (閲覧を継続)"},
		"rtopo.local_host":      {"本机", "本機", "Local Host", "ローカルホスト"},
		"netdiag.unlimited":     {"不限", "不限", "Unlimited", "無制限"},
		"netdiag.count_ph":      {"0=不限", "0=不限", "0=Unlim", "0=無制限"},
		"netdiag.lbl_dir":       {"方向", "方向", "Direction", "方向"},
		"netdiag.dir_all":       {"全部", "全部", "All", "すべて"},
		"netdiag.dir_in":        {"入站", "入站", "In", "受信"},
		"netdiag.dir_out":       {"出站", "出站", "Out", "送信"},
		"netdiag.lbl_duration":  {"自动停止", "自動停止", "Auto Stop", "自動停止"},
		"netdiag.lbl_buffer":    {"缓冲区", "緩衝區", "Buffer", "バッファ"},
		"netdiag.buf_default":   {"默认", "預設", "Default", "既定"},
		"netdiag.no_promisc":    {"非混杂 (-p)", "非混雜 (-p)", "No-Promisc", "非プロミス (-p)"},
		"netdiag.resolve_names": {"解析域名", "解析網域", "Resolve DNS", "名前解決"},
		"netdiag.bpf_combine":   {"+ AND 组合", "+ AND 組合", "+ AND Mode", "+ AND 結合"},
		"netdiag.bpf_combine_tip": {"开启后点击快捷过滤将以 and 叠加到当前 BPF", "開啟後點擊快捷過濾將以 and 疊加到目前 BPF", "When enabled, clicking filter presets appends them with 'and'", "有効時はプリセットを and で追記します"},
		"netdiag.qf_no_ssh":     {"排除 SSH", "排除 SSH", "Exclude SSH", "SSH 除外"},
		"netdiag.qf_tls_hs":     {"TLS 握手", "TLS 交握", "TLS Handshake", "TLS ハンドシェイク"},
		"netdiag.qf_db_cache":   {"DB / 缓存", "DB / 快取", "DB / Cache", "DB / キャッシュ"},
		"netdiag.qf_large_pkt":  {"大包 >1KB", "大封包 >1KB", "Large >1KB", "大型 >1KB"},
		"netdiag.reset_filters": {"重置过滤", "重設過濾", "Reset Filters", "フィルタ初期化"},
		"netdiag.pathdiag_short": {"链路诊断", "鏈路診斷", "Path Diag", "経路診断"},
		"netdiag.copy_cmd":      {"复制命令", "複製指令", "Copy Cmd", "コマンドコピー"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
