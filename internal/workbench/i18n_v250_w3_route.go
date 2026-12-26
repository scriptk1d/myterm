// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file i18n_v250_w3_route.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for the unified Network Route & Tunnel
 *        card, 1-click tunnel deselection, and Userspace WireGuard 4-mode inbound service policy.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"route.tab_title":         {"隧道与跳板", "隧道與跳板", "Route & Tunnel", "経路と踏み台"},
		"route.tab_active_fmt":    {"隧道与跳板 · %s", "隧道與跳板 · %s", "Route & Tunnel · %s", "経路と踏み台 · %s"},
		"route.banner_active_fmt": {"当前隧道跳板: %s", "目前隧道跳板: %s", "Active Tunnel: %s", "有効なトンネル: %s"},
		"route.banner_change":     {"切换跳板", "切換跳板", "Change Route", "経路変更"},
		"route.card_title":        {"网络路径与隧道跳板", "網路路徑與隧道跳板", "Network Route & Tunnel", "ネットワーク経路と踏み台"},
		"route.mode_direct":       {"直连", "直連", "Direct", "直接接続"},
		"route.mode_wireguard":    {"WireGuard 隧道", "WireGuard 隧道", "WireGuard Tunnel", "WireGuard トンネル"},
		"route.mode_ssh_jump":     {"SSH 跳板机", "SSH 跳板機", "SSH Jump Host", "SSH 踏み台"},
		"route.mode_chain":        {"多级转发链", "多級轉發鏈", "Multi-Hop Chain", "多段リレーチェーン"},
		"route.mode_proxy":        {"SOCKS5 / HTTP 代理", "SOCKS5 / HTTP 代理", "SOCKS5 / HTTP Proxy", "SOCKS5 / HTTP プロキシ"},
		"route.clear_to_direct":   {"取消隧道", "取消隧道", "Clear Tunnel", "トンネル解除"},
		"route.clear_tip":         {"清除所有跳板与代理配置并恢复直连", "清除所有跳板與代理設定並恢復直連", "Clear tunnel/proxy selection and revert to Direct connection", "すべての踏み台・プロキシ設定を解除して直接接続に戻す"},
		"route.wg_none_direct":    {"不使用 (直连)", "不使用 (直連)", "None (Direct)", "なし (直接接続)"},
		"route.wg_toggle_tip":     {"点击选用该隧道；再次点击已选隧道即可取消并恢复直连", "點擊選用該隧道；再次點擊已選隧道即可取消並恢復直連", "Click to select tunnel; click again to deselect and revert to Direct", "クリックで選択、再クリックで解除して直接接続に戻ります"},
		"route.wg_online":         {"在线", "在線", "Online", "オンライン"},
		"route.wg_autostart":      {"按需自动启动", "按需自動啟動", "Auto-start", "自動起動"},
		"route.wg_manage":         {"管理组网", "管理組網", "Manage Mesh", "メッシュ管理"},
		"route.wg_empty":          {"暂无已保存的 WireGuard 隧道", "暫無已儲存的 WireGuard 隧道", "No saved WireGuard tunnels yet", "保存済み WireGuard トンネルがありません"},
		"route.ssh_saved_label":   {"不选用书签 (手动填写下方地址)", "不選用書籤 (手動填寫下方位址)", "Manual SSH Jump Address Below", "下で手動入力 (ブックマーク未使用)"},
		"route.ssh_custom_ph":     {"或手动输入 user@host:port", "或手動輸入 user@host:port", "Or enter user@host:port", "または user@host:port を入力"},
		"route.ssh_empty":         {"暂无已保存的 SSH 书签，请在下方输入跳板地址", "暫無已儲存的 SSH 書籤，請在下方輸入跳板位址", "No saved SSH bookmarks; enter jump host below", "保存済み SSH ブックマークがありません。下に入力してください"},
		"route.chain_empty":       {"暂无已保存的多级转发链", "暫無已儲存的多級轉發鏈", "No saved forwarding chains yet", "保存済みリレーチェーンがありません"},
		"route.chain_manage":      {"新建转发链", "新建轉發鏈", "New Chain", "チェーン作成"},
		"route.proxy_host":        {"代理主机", "代理主機", "Proxy Host", "プロキシホスト"},
		"route.proxy_port":        {"端口", "連接埠", "Port", "ポート"},
		"route.proxy_auth_toggle": {"代理认证 (用户名/密码)", "代理認證 (使用者名稱/密碼)", "Proxy Auth (Username / Password)", "プロキシ認証 (ユーザー/パスワード)"},
		"route.proxy_user":        {"用户名", "使用者名稱", "Username", "ユーザー名"},
		"route.proxy_pass":        {"密码", "密碼", "Password", "パスワード"},
		"route.secondary_add":     {"+ 叠加二级跳板", "+ 疊加二級跳板", "+ Add Secondary Hop", "+ 第2ホップを追加"},
		"route.secondary_remove":  {"移除二级跳板", "移除二級跳板", "Remove Secondary Hop", "第2ホップを削除"},
		"route.secondary_spec_ph": {"user@bastion:22 或 socks5://10.0.0.2:1080", "user@bastion:22 或 socks5://10.0.0.2:1080", "user@bastion:22 or socks5://10.0.0.2:1080", "user@bastion:22 または socks5://10.0.0.2:1080"},
		"route.adv_title":         {"高级与预连接 (WoL / 敲门 / TLS)", "進階與預連線 (WoL / 敲門 / TLS)", "Advanced & TLS (WoL / Knock)", "詳細と TLS (WoL / ノック)"},
		"route.adv_wol_mac":       {"Wake-on-LAN 目标 MAC", "Wake-on-LAN 目標 MAC", "Wake-on-LAN Target MAC", "Wake-on-LAN 対象 MAC"},
		"route.adv_wol_bcast":     {"Wake-on-LAN 广播地址", "Wake-on-LAN 廣播位址", "Wake-on-LAN Broadcast", "Wake-on-LAN ブロードキャスト"},
		"route.adv_port_knock":    {"端口敲门序列", "連接埠敲門序列", "Port Knocking Sequence", "ポートノッキング手順"},
		"route.mydesk_relay_note": {"MyDesk 公网中继策略（与上方网络隧道独立）", "MyDesk 公網中繼策略（與上方網路隧道獨立）", "MyDesk Public Relay Policy (independent of upstream tunnel above)", "MyDesk 公開リレー設定（上のトンネルとは独立）"},
		"route.summary_fmt":       {"已选: %s", "已選: %s", "Route: %s", "経路: %s"},
		"kr.conn_unbind":          {"取消绑定", "取消綁定", "Unbind", "バインド解除"},

		// Userspace WireGuard 4-Mode Inbound Exposure Policy (No-TUN Host Port Access)
		"wg.ingress_title":              {"用户态入站暴露策略 (免 TUN 接收隧道访问)", "使用者態入站暴露策略 (免 TUN 接收隧道存取)", "Userspace Inbound Policy (No-TUN Host Access)", "ユーザー空間インバウンド方針 (TUN 不要)"},
		"wg.ingress_all_local":          {"本机全部端口 (免配置)", "本機全部連接埠 (免設定)", "All Local Ports (Zero-Config)", "全ローカルポート (設定不要)"},
		"wg.ingress_builtin":            {"仅本软件服务 (安全隔离)", "僅本軟體服務 (安全隔離)", "myterm Services Only (Isolated)", "myterm 内蔵サービスのみ (分離)"},
		"wg.ingress_custom":             {"自定义端口与映射", "自訂連接埠與映射", "Custom Ports & Mapping", "カスタムポートと転送"},
		"wg.ingress_off":                {"仅出站跳板 (禁入站)", "僅出站跳板 (禁入站)", "Outbound Bastion Only", "アウトバウンド専用"},
		"wg.ingress_rules_lbl":          {"允许入站端口或转发映射 (自动包含运行中的 myterm 内置服务)", "允許入站連接埠或轉發映射 (自動包含執行中的 myterm 內建服務)", "Allowed Ports or L4 Target Mappings (active myterm services auto-included)", "許可ポートまたは L4 転送マップ (稼働中の myterm サービスは自動許可)"},
		"wg.ingress_rules_ph":           {"例: 22, 3389, 8080->3000, 3306->192.168.1.50:3306", "例: 22, 3389, 8080->3000, 3306->192.168.1.50:3306", "e.g. 22, 3389, 8080->3000, 3306->192.168.1.50:3306", "例: 22, 3389, 8080->3000, 3306->192.168.1.50:3306"},
		"wg.ingress_apply_rules":        {"应用规则", "套用規則", "Apply Rules", "ルール適用"},
		"wg.ingress_builtin_active_fmt": {"当前自动暴露内置服务: %s", "目前自動暴露內建服務: %s", "Auto-exposed myterm services: %s", "自動公開中の内蔵サービス: %s"},
		"wg.ingress_builtin_none":       {"当前暂无运行中的内置服务（开启 MyDesk / Rsync / 文件或屏幕共享后自动暴露，无需手动填端口）", "目前暫無執行中的內建服務（開啟 MyDesk / Rsync / 檔案或螢幕共享後自動暴露，無需手動填連接埠）", "No active myterm services right now (auto-exposed as soon as MyDesk, Rsync, or File/Screen Share starts)", "現在稼働中の内蔵サービスはありません（MyDesk / Rsync / 共有の起動時に自動公開されます）"},
		"wg.ingress_all_local_note":     {"免 TUN 零配置：对端访问虚拟 IP 任意端口时由用户态协议栈自动桥接至 127.0.0.1:<端口>（注：本机系统服务看到的来源 IP 为 127.0.0.1）", "免 TUN 零設定：對端存取虛擬 IP 任意連接埠時由使用者態協定堆疊自動橋接至 127.0.0.1:<連接埠>（註：本機系統服務看到的來源 IP 為 127.0.0.1）", "Zero-config No-TUN: userspace stack auto-bridges inbound VIP ports to 127.0.0.1:<port> (note: local daemons see source IP 127.0.0.1)", "TUN 不要・設定ゼロ: 仮想 IP 宛の通信を 127.0.0.1:<port> へ自動ブリッジします（ローカルサービスからは送信元 127.0.0.1 に見えます）"},
		"wg.ingress_off_note":           {"仅允许从本机通过该隧道向外发起连接 (wg:// 跳板)，拒绝所有来自对端的入站端口请求（ICMP Ping 仍可连通）", "僅允許從本機透過該隧道向外發起連線 (wg:// 跳板)，拒絕所有來自對端的入站連接埠請求（ICMP Ping 仍可連通）", "Outbound wg:// jump host only; rejects all inbound TCP/UDP connections from peers (ICMP Ping remains active)", "このトンネル経由の発信接続 (wg://) のみ許可し、ピアからの着信ポート接続をすべて拒否します"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
