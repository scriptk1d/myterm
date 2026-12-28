/**
 * @file i18n_v137.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.37.0`:
 *        1. MyDesk 3-tier UDP + P2P NAT Hole Punching transport HUD & Self-Hosted Public Raw TCP/UDP Port Penetration.
 *        2. Process & Listening Ports `sudo` elevation & `/proc` executable/FD binding inspection.
 *        3. Visual Inspector de-jargoned labels (no "Structured Log" or "JSON" technical labels).
 *        4. Collapsible Host Monitor cards, categorized NIC tree (`Physical`/`Bridges`/`Virtual`), & physical NIC LED blink.
 *        5. QuickBar sorting, pinning, compact mode, & flexible target environment filter strip.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV137 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV137("en", map[string]string{
		"mydesk.prefer_udp_p2p":     "Prefer UDP Direct & P2P NAT Hole Punching (auto-fallback TCP Relay)",
		"ptun.title":                "Public TCP / UDP Port Penetration",
		"ptun.desc":                 "Expose any local or LAN TCP/UDP port onto a real public IP:Port via your self-hosted Relay Hub (--mydesk-relay) with zero client agents.",
		"ptun.use_hub_btn":          "Use Local Hub",
		"ptun.relay_ph":             "Relay Hub (relay.example.com:21118)",
		"ptun.token_ph":             "Relay Token",
		"ptun.name_ph":              "Label (e.g. Office SSH / Telemetry UDP)",
		"ptun.local_ph":             "Local Target (127.0.0.1:22)",
		"ptun.pub_port_ph":          "Public Port (0=Auto)",
		"ptun.start_btn":            "Expose Port",
		"ptun.stop_all_btn":         "Stop All",
		"ptun.copy_btn":             "Copy",
		"ptun.open_btn":             "Open",
		"ptun.stop_btn":             "Stop",
		"ptun.empty_hint":           "No active public TCP/UDP port mappings.",
		"ptun.started_msg":          "Public port penetration active",
		"cftunnel.quick_http_note":  "Note: Cloudflare Quick Tunnels (*.trycloudflare.com) only expose HTTP/HTTPS at the public edge. For raw public TCP/UDP ports without client cloudflared, use Public TCP / UDP Port Penetration.",

		// Process & Listening Ports Manager (`sudo` + `/proc` Exe/FD bindings)
		"proc.sudo_enum_btn":        "sudo Elevate (PID / Process / File Bindings)",
		"proc.sudo_prompt_note":     "Root privileges required to inspect all PID/socket file bindings — enter sudo password.",

		// De-jargoned Visual Inspector (no "Structured Log" or "JSON")
		"insp.mode_tree":            "Visual Tree",
		"insp.mode_logs":            "Log Visualizer",
		"insp.mode_raw":             "Raw Text",
		"insp.copy_subtree_json":    "Copy Subtree",
		"insp.json_line_tree":       "Entry Field Details",
		"insp.detail_folder_tip":    "Node containing %s — use Left/Right arrows to fold/expand, or click Copy Subtree.",

		// Host Monitor Collapsible Cards, Categorized NIC Tree & Physical Port LED Blink
		"host.nic_cat_physical":     "Physical NICs",
		"host.nic_cat_bridge":       "Bridges",
		"host.nic_cat_virtual":      "Virtual & Tunnels",
		"host.copy_nic_tip":         "Copy interface details (IP, MAC, Speed, Traffic)",
		"host.blink_btn_tip":        "Blink physical NIC port LED for 10s (ethtool -p)",
		"host.blinking_active":      "Physical NIC port LED is blinking (10s)...",
		"host.blink_started_msg":    "Blinking physical port LED on %s for %ds (ethtool -p)...",
		"host.blink_unsupported_msg": "Physical port LED identification requires a Linux physical NIC with ethtool support.",

		// Quick Commands Sorting, Pinning & Flexible Target Selector
		"snippet.sort_menu_tip":     "Sort Quick Commands (Custom / Name / Slash Trigger)",
		"snippet.sort_custom":       "Custom / Manual Order (Pinned First)",
		"snippet.sort_name_asc":     "Name (A -> Z)",
		"snippet.sort_name_desc":    "Name (Z -> A)",
		"snippet.sort_trigger":      "Slash Trigger (/cmd)",
		"snippet.compact_btn":       "Compact",
		"snippet.compact_tip":       "Toggle compact single-row vs detailed Quick Command cards",
		"snippet.target_emb":        "Embedded",
		"snippet.pin_top":           "Pin to Top",
		"snippet.unpin_top":         "Unpin",
		"snippet.move_up":           "Move Up",
		"snippet.move_down":         "Move Down",
	})

	mergeV137("zh-CN", map[string]string{
		"mydesk.prefer_udp_p2p":     "优先启用 UDP 低延迟传输与 P2P 打洞直连（失败自动回退 TCP 中继）",
		"ptun.title":                "公网原生 TCP / UDP 端口穿透",
		"ptun.desc":                 "基于自建中继节点（--mydesk-relay）将本机或内网任意 TCP/UDP 端口直接映射为公网 IP:Port，访问端无需安装 cloudflared 或 WARP。",
		"ptun.use_hub_btn":          "填入本机中继",
		"ptun.relay_ph":             "公网中继地址 (relay.example.com:21118)",
		"ptun.token_ph":             "中继口令 (可选)",
		"ptun.name_ph":              "映射名称 (如 Office SSH / FPGA UDP)",
		"ptun.local_ph":             "本地或内网目标 (127.0.0.1:22)",
		"ptun.pub_port_ph":          "公网端口 (0=自动)",
		"ptun.start_btn":            "启动公网穿透",
		"ptun.stop_all_btn":         "全部停止",
		"ptun.copy_btn":             "复制",
		"ptun.open_btn":             "连接",
		"ptun.stop_btn":             "停止",
		"ptun.empty_hint":           "暂无运行中的公网 TCP/UDP 端口穿透映射。",
		"ptun.started_msg":          "公网端口穿透映射已就绪",
		"cftunnel.quick_http_note":  "提示：Cloudflare Quick Tunnel (*.trycloudflare.com) 边缘仅分配 HTTP/HTTPS 访问；如需免客户端直连公网原生 TCP / UDP 端口，请使用「公网原生 TCP / UDP 端口穿透」。",

		"proc.sudo_enum_btn":        "sudo 提权 (列出全部 PID/进程/文件绑定)",
		"proc.sudo_prompt_note":     "需要 sudo 权限以读取全部进程的 PID、可执行文件与套接字句柄绑定。",

		"insp.mode_tree":            "可视化目录树",
		"insp.mode_logs":            "日志可视化",
		"insp.mode_raw":             "原始文本",
		"insp.copy_subtree_json":    "复制节点内容",
		"insp.json_line_tree":       "行字段详情",
		"insp.detail_folder_tip":    "节点共包含 %s — 支持方向键 ←/→ 折叠展开，或一键复制当前节点内容。",

		"host.nic_cat_physical":     "物理网卡",
		"host.nic_cat_bridge":       "网桥接口",
		"host.nic_cat_virtual":      "虚拟与隧道网卡",
		"host.copy_nic_tip":         "复制网卡完整信息 (IP / MAC / 速率 / 流量)",
		"host.blink_btn_tip":        "物理网口指示灯闪烁定位 10 秒 (ethtool -p)",
		"host.blinking_active":      "物理网口指示灯正在闪烁定位中 (10s)...",
		"host.blink_started_msg":    "已触发物理网卡 %s 端口指示灯闪烁 %d 秒 (ethtool -p)...",
		"host.blink_unsupported_msg": "物理网口闪灯定位仅支持安装了 ethtool 的 Linux 物理网卡。",

		"snippet.sort_menu_tip":     "快捷指令排序方式 (自定义 / 名称 / 触发词)",
		"snippet.sort_custom":       "自定义手动排序 (置顶优先)",
		"snippet.sort_name_asc":     "按名称升序 (A -> Z)",
		"snippet.sort_name_desc":    "按名称降序 (Z -> A)",
		"snippet.sort_trigger":      "按斜杠触发词 (/cmd)",
		"snippet.compact_btn":       "紧凑",
		"snippet.compact_tip":       "切换紧凑单行列表或详细命令卡片展示",
		"snippet.target_emb":        "嵌入式",
		"snippet.pin_top":           "置顶该指令",
		"snippet.unpin_top":         "取消置顶",
		"snippet.move_up":           "上移一位",
		"snippet.move_down":         "下移一位",
	})

	mergeV137("zh-TW", map[string]string{
		"mydesk.prefer_udp_p2p":     "優先啟用 UDP 低延遲傳輸與 P2P 打洞直連（失敗自動回退 TCP 中繼）",
		"ptun.title":                "公網原生 TCP / UDP 連接埠穿透",
		"ptun.desc":                 "透過自建中繼節點（--mydesk-relay）將本機或內網任意 TCP/UDP 連接埠直接映射為公網 IP:Port，存取端無需安裝 cloudflared 或 WARP。",
		"ptun.use_hub_btn":          "填入本機中繼",
		"ptun.relay_ph":             "公網中繼位址 (relay.example.com:21118)",
		"ptun.token_ph":             "中繼口令 (選填)",
		"ptun.name_ph":              "映射名稱 (如 Office SSH / FPGA UDP)",
		"ptun.local_ph":             "本機或內網目標 (127.0.0.1:22)",
		"ptun.pub_port_ph":          "公網埠 (0=自動)",
		"ptun.start_btn":            "啟動公網穿透",
		"ptun.stop_all_btn":         "全部停止",
		"ptun.copy_btn":             "複製",
		"ptun.open_btn":             "連線",
		"ptun.stop_btn":             "停止",
		"ptun.empty_hint":           "目前無執行中的公網 TCP/UDP 連接埠穿透映射。",
		"ptun.started_msg":          "公網連接埠穿透映射已就緒",
		"cftunnel.quick_http_note":  "提示：Cloudflare Quick Tunnel (*.trycloudflare.com) 邊緣僅分配 HTTP/HTTPS 存取；如需免用戶端直連公網原生 TCP / UDP 連接埠，請使用「公網原生 TCP / UDP 連接埠穿透」。",

		"proc.sudo_enum_btn":        "sudo 提權 (列出全部 PID/程序/檔案綁定)",
		"proc.sudo_prompt_note":     "需要 sudo 權限以讀取全部程序的 PID、執行檔與 Socket 控制代碼綁定。",

		"insp.mode_tree":            "視覺化目錄樹",
		"insp.mode_logs":            "日誌視覺化",
		"insp.mode_raw":             "原始文字",
		"insp.copy_subtree_json":    "複製節點內容",
		"insp.json_line_tree":       "行欄位詳情",
		"insp.detail_folder_tip":    "節點共包含 %s — 支援方向鍵 ←/→ 折疊展開，或一鍵複製目前節點內容。",

		"host.nic_cat_physical":     "實體網卡",
		"host.nic_cat_bridge":       "網橋介面",
		"host.nic_cat_virtual":      "虛擬與通道網卡",
		"host.copy_nic_tip":         "複製網卡完整資訊 (IP / MAC / 速率 / 流量)",
		"host.blink_btn_tip":        "實體網口指示燈閃爍定位 10 秒 (ethtool -p)",
		"host.blinking_active":      "實體網口指示燈正在閃爍定位中 (10s)...",
		"host.blink_started_msg":    "已觸發實體網卡 %s 連接埠指示燈閃爍 %d 秒 (ethtool -p)...",
		"host.blink_unsupported_msg": "實體網口閃燈定位僅支援安裝了 ethtool 的 Linux 實體網卡。",

		"snippet.sort_menu_tip":     "快捷指令排序方式 (自訂 / 名稱 / 觸發詞)",
		"snippet.sort_custom":       "自訂手動排序 (置頂優先)",
		"snippet.sort_name_asc":     "依名稱遞增 (A -> Z)",
		"snippet.sort_name_desc":    "依名稱遞減 (Z -> A)",
		"snippet.sort_trigger":      "依斜線觸發詞 (/cmd)",
		"snippet.compact_btn":       "緊湊",
		"snippet.compact_tip":       "切換緊湊單行清單或詳細命令卡片展示",
		"snippet.target_emb":        "嵌入式",
		"snippet.pin_top":           "置頂該指令",
		"snippet.unpin_top":         "取消置頂",
		"snippet.move_up":           "上移一位",
		"snippet.move_down":         "下移一位",
	})

	mergeV137("ja", map[string]string{
		"mydesk.prefer_udp_p2p":     "UDP 低遅延転送と P2P ホールパンチ直結を優先（失敗時は TCP リレーへ自動フォールバック）",
		"ptun.title":                "公開 Raw TCP / UDP ポート貫通",
		"ptun.desc":                 "自前リレー Hub (--mydesk-relay) 経由でローカル/LAN の任意 TCP・UDP ポートを公開 IP:Port へ直接公開（クライアント側エージェント不要）。",
		"ptun.use_hub_btn":          "ローカル Hub を使用",
		"ptun.relay_ph":             "リレー Hub (relay.example.com:21118)",
		"ptun.token_ph":             "トークン (任意)",
		"ptun.name_ph":              "ラベル (例: Office SSH / Telemetry UDP)",
		"ptun.local_ph":             "ローカル転送先 (127.0.0.1:22)",
		"ptun.pub_port_ph":          "公開ポート (0=自動)",
		"ptun.start_btn":            "ポート公開開始",
		"ptun.stop_all_btn":         "すべて停止",
		"ptun.copy_btn":             "コピー",
		"ptun.open_btn":             "接続",
		"ptun.stop_btn":             "停止",
		"ptun.empty_hint":           "稼働中の公開 TCP/UDP ポートマッピングはありません。",
		"ptun.started_msg":          "公開ポート貫通を開始しました",
		"cftunnel.quick_http_note":  "注: Cloudflare Quick Tunnel (*.trycloudflare.com) は HTTP/HTTPS 専用です。クライアント側 cloudflared 不要の Raw TCP/UDP 公開には「公開 Raw TCP / UDP ポート貫通」を使用してください。",

		"proc.sudo_enum_btn":        "sudo 昇格 (全 PID/プロセス/ファイル紐付け表示)",
		"proc.sudo_prompt_note":     "全プロセスの PID・実行ファイル・ソケット FD を取得するには sudo 権限が必要です。",

		"insp.mode_tree":            "ビジュアルツリー",
		"insp.mode_logs":            "ログビジュアライザ",
		"insp.mode_raw":             "生テキスト",
		"insp.copy_subtree_json":    "ノード内容をコピー",
		"insp.json_line_tree":       "フィールド詳細",
		"insp.detail_folder_tip":    "ノード内 %s — 左右キーで開閉、またはノード内容をコピーできます。",

		"host.nic_cat_physical":     "物理 NIC",
		"host.nic_cat_bridge":       "ブリッジ",
		"host.nic_cat_virtual":      "仮想・トンネル NIC",
		"host.copy_nic_tip":         "NIC 情報をコピー (IP / MAC / 速度 / 通信量)",
		"host.blink_btn_tip":        "物理ポート LED を 10 秒間点滅 (ethtool -p)",
		"host.blinking_active":      "物理ポート LED 点滅中 (10s)...",
		"host.blink_started_msg":    "物理 NIC %s のポート LED を %d 秒間点滅中 (ethtool -p)...",
		"host.blink_unsupported_msg": "物理ポート LED 点滅は ethtool 対応の Linux 物理 NIC のみ利用可能です。",

		"snippet.sort_menu_tip":     "クイックコマンド並び替え (カスタム / 名前 / トリガー)",
		"snippet.sort_custom":       "カスタム順 (ピン留め優先)",
		"snippet.sort_name_asc":     "名前順 (A -> Z)",
		"snippet.sort_name_desc":    "名前順 (Z -> A)",
		"snippet.sort_trigger":      "トリガー順 (/cmd)",
		"snippet.compact_btn":       "コンパクト",
		"snippet.compact_tip":       "コンパクト1行表示と詳細カード表示を切替",
		"snippet.target_emb":        "組込み",
		"snippet.pin_top":           "先頭にピン留め",
		"snippet.unpin_top":         "ピン留め解除",
		"snippet.move_up":           "上へ移動",
		"snippet.move_down":         "下へ移動",
	})
}
