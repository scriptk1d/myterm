/**
 * @file i18n_v149.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) and dynamic Schema term extensions for `myterm v1.49.0`:
 *        1. Renames `PanelTunnels` / `header.tunnels` to `Toolkit` across all four locales.
 *        2. Adds subnet/CIDR/IP LAN discovery labels for both the collapsible Toolkit scanner and `New Connection -> MyDesk`.
 *        3. Localizes MyDesk Host port/quality/FPS controls, Remote Desktop HUD monitor/quality selectors, and MyDesk New Connection Schema fields.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV149 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV149("en", map[string]string{
		"header.tunnels":            "Toolkit",
		"panel.tunnels":             "Toolkit",
		"menu.tunnels_tftp":         "Toolkit (Local Sharing, Host Services, LAN Scanner & Tunnels)",
		"toolkit.lan_title":         "LAN & Subnet Host Discovery",
		"toolkit.lan_subnet_ph":     "Blank = local broadcast, or enter CIDR / range / IP (e.g. 172.20.5.0/24, 172.20.5.1-254, 172.20.5.150)",
		"toolkit.lan_local_bcast":   "Local Broadcast",
		"toolkit.lan_new_conn_btn":  "New Connection",
		"toolkit.hub_title":         "Self-Hosted Public NAT Relay Hub (:21118)",
		"mydesk.lbl_listen_port":    "Port",
		"mydesk.lbl_quality":        "Codec Quality",
		"mydesk.lbl_fps":            "Target FPS",
		"desk.disp_primary":         "Primary",
		"desk.disp_all":             "All Screens",
		"desk.disp_index_fmt":       "Screen %d",
		"desk.qual_auto":            "Auto",
		"desk.qual_balanced":        "Balanced",
		"desk.qual_low":             "Low BW",
		"desk.qual_lossless":        "Lossless",
		"conn.mydesk_scan_title":    "LAN & Subnet MyDesk Device Discovery",
		"conn.mydesk_fill_btn":      "Use Host",
		"conn.mydesk_need_target":   "Please enter either a Target Host IP or a 9-digit Remote Device ID",
	})

	mergeV149("zh-CN", map[string]string{
		"header.tunnels":            "工具集",
		"panel.tunnels":             "工具集",
		"menu.tunnels_tftp":         "工具集（本地共享、被控服务、网段探测与穿透转发）",
		"toolkit.lan_title":         "局域网与指定网段设备探测",
		"toolkit.lan_subnet_ph":     "留空广播本机网段，或输入网段/IP（如 172.20.5.0/24、172.20.5.1-254、172.20.5.150）",
		"toolkit.lan_local_bcast":   "本机广播",
		"toolkit.lan_new_conn_btn":  "新建连接",
		"toolkit.hub_title":         "自建零信任公网中继服务 (:21118)",
		"mydesk.lbl_listen_port":    "端口",
		"mydesk.lbl_quality":        "编码画质",
		"mydesk.lbl_fps":            "目标帧率",
		"desk.disp_primary":         "主屏幕",
		"desk.disp_all":             "全部屏幕",
		"desk.disp_index_fmt":       "屏幕 %d",
		"desk.qual_auto":            "自适应",
		"desk.qual_balanced":        "均衡",
		"desk.qual_low":             "低带宽",
		"desk.qual_lossless":        "无损",
		"conn.mydesk_scan_title":    "局域网 / 指定网段设备探测",
		"conn.mydesk_fill_btn":      "填入参数",
		"conn.mydesk_need_target":   "请填写目标主机 IP 或 9 位远端设备识别码（二者至少填一项）",
	})

	mergeV149("zh-TW", map[string]string{
		"header.tunnels":            "工具集",
		"panel.tunnels":             "工具集",
		"menu.tunnels_tftp":         "工具集（本機分享、被控服務、網段探測與穿透轉發）",
		"toolkit.lan_title":         "區域網路與指定網段設備探測",
		"toolkit.lan_subnet_ph":     "留空廣播本機網段，或輸入網段/IP（如 172.20.5.0/24、172.20.5.1-254、172.20.5.150）",
		"toolkit.lan_local_bcast":   "本機廣播",
		"toolkit.lan_new_conn_btn":  "新增連線",
		"toolkit.hub_title":         "自建零信任公網中繼服務 (:21118)",
		"mydesk.lbl_listen_port":    "連接埠",
		"mydesk.lbl_quality":        "編碼畫質",
		"mydesk.lbl_fps":            "目標幀率",
		"desk.disp_primary":         "主螢幕",
		"desk.disp_all":             "全部螢幕",
		"desk.disp_index_fmt":       "螢幕 %d",
		"desk.qual_auto":            "自適應",
		"desk.qual_balanced":        "均衡",
		"desk.qual_low":             "低頻寬",
		"desk.qual_lossless":        "無損",
		"conn.mydesk_scan_title":    "區域網路 / 指定網段設備探測",
		"conn.mydesk_fill_btn":      "填入參數",
		"conn.mydesk_need_target":   "請填寫目標主機 IP 或 9 位遠端設備識別碼（二者至少填一項）",
	})

	mergeV149("ja", map[string]string{
		"header.tunnels":            "ツールキット",
		"panel.tunnels":             "ツールキット",
		"menu.tunnels_tftp":         "ツールキット（共有・ホスト・LANスキャン・トンネル）",
		"toolkit.lan_title":         "LAN・指定サブネット機器探索",
		"toolkit.lan_subnet_ph":     "空欄でローカルブロードキャスト、または CIDR/範囲/IP（例: 172.20.5.0/24, 172.20.5.150）",
		"toolkit.lan_local_bcast":   "ローカル探索",
		"toolkit.lan_new_conn_btn":  "新規接続",
		"toolkit.hub_title":         "セルフホスト公開 NAT 中継サーバー (:21118)",
		"mydesk.lbl_listen_port":    "ポート",
		"mydesk.lbl_quality":        "画質モード",
		"mydesk.lbl_fps":            "目標 FPS",
		"desk.disp_primary":         "メイン画面",
		"desk.disp_all":             "全画面",
		"desk.disp_index_fmt":       "画面 %d",
		"desk.qual_auto":            "自動",
		"desk.qual_balanced":        "バランス",
		"desk.qual_low":             "低帯域",
		"desk.qual_lossless":        "ロスレス",
		"conn.mydesk_scan_title":    "LAN / 指定サブネット機器探索",
		"conn.mydesk_fill_btn":      "反映",
		"conn.mydesk_need_target":   "接続先ホスト IP または 9桁のデバイス ID のいずれかを入力してください",
	})

	// Localize MyDesk New Connection Schema labels across Chinese and Japanese
	zhMyDeskSchema := map[string]string{
		"MyDesk E2EE Remote Control Configuration":                      "MyDesk 端到端加密远程桌面连接参数",
		"Target Host IP (Direct) or Public Relay Host":                  "目标主机 IP（直连）或公网中继地址",
		"TCP Port (21119 Direct / 21118 Public Relay)":                  "服务端口（21119 直连 / 21118 中继）",
		"Remote Device ID (For Public NAT Relay, Optional on LAN)":      "远端 9 位设备识别码（跨网中继必填，局域网直连可选）",
		"Access Password (E2EE)":                                        "端到端访问密码（10 位）",
		"Relay":                                                         "中继与传输",
		"Display":                                                       "画面与显示",
		"Advanced":                                                      "高级",
		"Explicit Public Relay Override (host:21118, Optional)":         "指定公网中继服务器（host:21118，可选）",
		"Relay Server Auth Token (Optional)":                            "中继服务器鉴权口令（可选）",
		"Network Transport & P2P NAT Traversal":                         "网络传输与 UDP P2P 打洞策略",
		"Auto (Prefer UDP P2P / Direct UDP, Fallback TCP Relay)":        "自动（优先 UDP 直连 / P2P 打洞，失败回退 TCP）",
		"Direct / P2P Low-Latency UDP":                                  "强制低延迟 UDP（直连 / P2P）",
		"TCP Only (Force Direct TCP or TCP Relay)":                      "仅 TCP（强制 TCP 直连或 TCP 中继）",
		"Remote Desktop Resolution":                                     "远程画面分辨率",
		"Native / Original Monitor Resolution (100%)":                   "原始显示器物理分辨率 (100%)",
		"Fit Viewer Window (Dynamic Auto-Scale)":                        "自适应当前控制端窗口大小",
		"Codec Quality Profile":                                         "图像编码画质策略",
		"Adaptive Hybrid (Lossless Zstd Text + JPEG Motion)":            "自适应混合编码（文字无损 Zstd + 动态 JPEG）",
		"100% Lossless Zstandard RGB (Sharpest UI / Code)":              "100% 无损原画（代码与文字最锐利）",
		"Balanced High-FPS Hybrid":                                      "高帧率均衡混合模式",
		"Low-Bandwidth WAN / Public Relay JPEG":                         "低带宽公网 / 中继流畅模式",
		"Target Frame Rate (FPS)":                                       "目标帧率上限 (FPS)",
		"View-Only Mode (Disable Mouse/Keyboard Control)":               "仅观看模式（禁止发送鼠标键盘控制）",
		"URI Path":                                                      "URI 附加路径",
	}
	for k, v := range zhMyDeskSchema {
		zhSchemaTerms[k] = v
	}

	jaMyDeskSchema := map[string]string{
		"MyDesk E2EE Remote Control Configuration":                 "MyDesk E2EE リモートデスクトップ接続設定",
		"Target Host IP (Direct) or Public Relay Host":             "接続先ホスト IP（直結）または中継ホスト",
		"TCP Port (21119 Direct / 21118 Public Relay)":             "ポート番号（直結 21119 / 中継 21118）",
		"Remote Device ID (For Public NAT Relay, Optional on LAN)": "リモートデバイス ID（9桁）",
		"Access Password (E2EE)":                                   "アクセスパスワード（E2EE）",
		"Relay":                                                    "中継・通信",
		"Display":                                                  "表示・画質",
		"Advanced":                                                 "詳細",
		"Target Frame Rate (FPS)":                                  "目標フレームレート (FPS)",
		"View-Only Mode (Disable Mouse/Keyboard Control)":          "閲覧のみモード（操作無効）",
	}
	for k, v := range jaMyDeskSchema {
		jaSchemaTerms[k] = v
	}
}
