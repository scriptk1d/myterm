// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file i18n_v234_wireguard.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for WireGuard Built-In Server,
 *        Built-In Client (App-Scoped / OS-TUN), and Universal WireGuard Bastion / ProxyJump.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"wg.title":            {"WireGuard 组网与跳板", "WireGuard 組網與跳板", "WireGuard Mesh & Bastion", "WireGuard メッシュと踏み台"},
		"wg.open_studio":      {"打开多租户与组网控制台", "開啟多租戶與組網控制台", "Open Multi-Tenant & Mesh Studio", "マルチテナント・メッシュコンソール"},
		"wg.status_running":   {"运行中", "執行中", "Running", "稼働中"},
		"wg.status_stopped":   {"已停止", "已停止", "Stopped", "停止中"},
		"wg.status_online":    {"在线", "在線", "Online", "オンライン"},
		"wg.status_idle":      {"空闲", "閒置", "Idle", "待機中"},
		"wg.status_disabled":  {"已禁用", "已停用", "Disabled", "無効"},
		"wg.srv_section":      {"内建组网服务端", "內建組網伺服器", "Built-in Server", "内蔵メッシュサーバー"},
		"wg.srv_start":        {"启动服务端", "啟動伺服器", "Start Server", "サーバー起動"},
		"wg.srv_stop":         {"停止服务端", "停止伺服器", "Stop Server", "サーバー停止"},
		"wg.srv_listen_ip":    {"监听网卡/IP", "監聽網卡/IP", "Listen NIC / IP", "待受 NIC / IP"},
		"wg.listen_all":       {"0.0.0.0 (监听全部网卡)", "0.0.0.0 (監聽全部網卡)", "0.0.0.0 (All Interfaces)", "0.0.0.0 (全インターフェース)"},
		"wg.listen_custom":    {"自定义监听 IP...", "自訂監聽 IP...", "Custom Listen IP...", "カスタム待受 IP..."},
		"wg.custom_ip_ph":     {"输入监听 IP，如 192.168.1.50", "輸入監聽 IP，如 192.168.1.50", "Enter listen IP, e.g. 192.168.1.50", "待受 IP を入力 (例: 192.168.1.50)"},
		"wg.srv_port":         {"UDP 端口", "UDP 連接埠", "UDP Port", "UDP ポート"},
		"wg.srv_subnet":       {"虚拟子网", "虛擬子網", "Virtual Subnet", "仮想サブネット"},
		"wg.srv_endpoint":     {"对外连接地址 (IP:Port)", "對外連線位址 (IP:Port)", "Public Endpoint (IP:Port)", "公開エンドポイント (IP:Port)"},
		"wg.srv_dns":          {"下发 DNS", "下發 DNS", "Client DNS", "配布 DNS"},
		"wg.srv_mtu":          {"MTU", "MTU", "MTU", "MTU"},
		"wg.srv_pubkey":       {"服务端公钥", "伺服器公鑰", "Server Public Key", "サーバー公開鍵"},
		"wg.srv_regen_keys":   {"重新生成密钥", "重新產生金鑰", "Regenerate Keys", "鍵を再生成"},
		"wg.srv_enable_tun":   {"尝试挂载系统 TUN 网卡 (可选)", "嘗試掛載系統 TUN 網卡 (可選)", "Attempt System OS TUN (Optional)", "システム TUN を試行 (任意)"},
		"wg.srv_summary_fmt":  {"在线 %d/%d · ↑ %s · ↓ %s", "在線 %d/%d · ↑ %s · ↓ %s", "Online %d/%d · TX %s · RX %s", "オンライン %d/%d · 送信 %s · 受信 %s"},
		"wg.quick_add_tenant": {"+ 快速新增租户", "+ 快速新增租戶", "+ Quick Add Tenant", "+ テナント追加"},
		"wg.tenant_name_ph":   {"租户名称 (如 laptop-home)", "租戶名稱 (如 laptop-home)", "Tenant name (e.g. laptop-home)", "テナント名 (例: laptop-home)"},
		"wg.tenant_split":     {"仅组网网段", "僅組網網段", "Split Tunnel", "スプリット"},
		"wg.tenant_full":      {"全局 0.0.0.0/0", "全域 0.0.0.0/0", "Full Tunnel", "フルトンネル"},
		"wg.tenant_enable":    {"启用", "啟用", "Enable", "有効"},
		"wg.tenant_disable":   {"禁用", "停用", "Disable", "無効"},
		"wg.tenant_kick":      {"踢出/禁用", "踢出/停用", "Kick/Disable", "切断/無効"},
		"wg.tenant_delete":    {"删除", "刪除", "Delete", "削除"},
		"wg.copy_conf":        {"复制 .conf", "複製 .conf", "Copy .conf", ".conf コピー"},
		"wg.view_conf":        {"查看配置文本", "檢視設定文字", "View Config", "設定表示"},
		"wg.export_conf":      {"导出 .conf", "匯出 .conf", "Export .conf", ".conf 出力"},
		"wg.import_to_client": {"导入为本机客户端", "匯入為本機用戶端", "Import to Client", "クライアントへ取込"},
		"wg.cli_section":      {"内建客户端与跳板", "內建用戶端與跳板", "Built-in Client & Bastion", "内蔵クライアントと踏み台"},
		"wg.cli_new_import":   {"+ 导入 .conf / 新建客户端", "+ 匯入 .conf / 新建用戶端", "+ Import .conf / New Client", "+ .conf 取込 / 新規"},
		"wg.cli_name_ph":      {"客户端名称 (如 office-vpn)", "用戶端名稱 (如 office-vpn)", "Client name (e.g. office-vpn)", "クライアント名 (例: office-vpn)"},
		"wg.cli_conf_ph":      {"在此粘贴标准 WireGuard .conf 内容...", "在此貼上標準 WireGuard .conf 內容...", "Paste standard WireGuard .conf content here...", "標準 WireGuard .conf の内容を貼り付け..."},
		"wg.cli_connect":      {"连接", "連線", "Connect", "接続"},
		"wg.cli_disconnect":   {"断开", "中斷", "Disconnect", "切断"},
		"wg.scope_app":        {"仅 myterm 内部作用域 (免驱动/免管理员)", "僅 myterm 內部作用域 (免驅動/免管理員)", "App-Scoped Only (No Driver / No Admin)", "myterm 内スコープ (ドライバ不要)"},
		"wg.scope_app_short":  {"仅 myterm 作用域", "僅 myterm 作用域", "App-Scoped", "myterm 内"},
		"wg.scope_tun":        {"系统全局 TUN 虚拟网卡", "系統全域 TUN 虛擬網卡", "System OS TUN Adapter", "システム TUN"},
		"wg.scope_tun_short":  {"系统 TUN 网卡", "系統 TUN 網卡", "System TUN", "システム TUN"},
		"wg.use_as_bastion":   {"以此隧道为跳板新建连接", "以此隧道為跳板新建連線", "New Connection via Tunnel", "このトンネル経由で新規接続"},
		"wg.picker_label":     {"选用 WireGuard 隧道跳板", "選用 WireGuard 隧道跳板", "Use WireGuard Tunnel Bastion", "WireGuard 踏み台を選択"},
		"wg.picker_empty":     {"暂无已保存隧道，点击新建或导入", "暫無已儲存隧道，點擊新建或匯入", "No saved WireGuard tunnels yet", "保存済みトンネルがありません"},
		"wg.tab_server":       {"服务端与多租户管理", "伺服器與多租戶管理", "Server & Multi-Tenant", "サーバーとマルチテナント"},
		"wg.tab_status":       {"实时连接状态", "即時連線狀態", "Live Peer Status", "ライブ接続状態"},
		"wg.tab_client":       {"内建客户端与跳板", "內建用戶端與跳板", "Client Tunnels & Bastion", "クライアントと踏み台"},
		"wg.col_tenant":       {"租户", "租戶", "Tenant", "テナント"},
		"wg.col_vip":          {"虚拟 IP", "虛擬 IP", "Virtual IP", "仮想 IP"},
		"wg.col_endpoint":     {"远端端点", "遠端端點", "Remote Endpoint", "リモート端点"},
		"wg.col_handshake":    {"最近握手", "最近握手", "Last Handshake", "最終ハンドシェイク"},
		"wg.col_traffic":      {"流量 (TX / RX)", "流量 (TX / RX)", "Traffic (TX / RX)", "通信量 (TX / RX)"},
		"wg.refresh_status":   {"刷新状态", "重新整理狀態", "Refresh Status", "状態を更新"},
		"wg.close":            {"关闭", "關閉", "Close", "閉じる"},
		"wg.save_import":      {"解析并保存", "解析並儲存", "Parse & Save", "解析して保存"},
		"wg.copied_toast":     {"已复制到剪贴板", "已複製到剪貼簿", "Copied to clipboard", "クリップボードにコピーしました"},
		"wg.never":            {"从未", "從未", "Never", "なし"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
