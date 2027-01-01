// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v243_ux.go
 * @brief Four-locale (en, zh-CN, zh-TW, ja) human-centric UX strings eliminating raw
 *        serial numbers, wire-protocol prefixes, manual package typing, and raw URL hurdles
 *        across ADB, OpenHarmony HDC, Kubernetes, Server BMC, and KVM dialogs/studios.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeUX := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeUX("en", map[string]string{
		// ADB & OpenHarmony HDC human ergonomics
		"hdc.usb_plug_hint":       "Plug in via USB and connect immediately (same as hdc shell) — no IP, port, or device enumeration needed.",
		"adb.ssh_auto_chip":       "Auto First Remote Device (Default)",
		"adb.btn_scan_remote_ssh": "Scan Remote Devices",
		"adb.runas_pick_app":      "Select Installed App",
		"adb.runas_load_apps":     "Load Installed Apps",
		"adb.runas_custom_toggle": "Custom Package",
		"adb.runas_no_apps":       "No user apps detected yet — click Refresh or enter package name",
		"adb.fwd_dir_lbl":         "Direction",
		"adb.fwd_local_lbl":       "Local Port",
		"adb.fwd_local_ph":        "Port (e.g. 8080, 0=Auto)",
		"adb.fwd_target_type":     "Device Target",
		"adb.fwd_type_tcp":        "TCP Port",
		"adb.fwd_type_abstract":   "App Socket (Abstract)",
		"adb.fwd_type_filesystem": "Unix Socket Path",
		"adb.fwd_remote_lbl":      "Device Port / Name",
		"adb.fwd_remote_ph":       "Port (e.g. 8080)",
		"adb.fwd_remote_sock_ph":  "Socket name (e.g. chrome_devtools_remote)",
		"adb.fwd_common_ports":    "Common Ports:",
		"adb.fwd_copy_local":      "Copy Local Address",
		"adb.screen_quality":      "Screen Quality",
		"adb.qual_auto":           "Auto (USB 1080p / Wi-Fi 720p)",
		"adb.qual_smooth":         "Smooth 720p",
		"adb.qual_hd":             "HD 1080p",
		"adb.qual_ultra":          "Original",

		// Kubernetes human ergonomics
		"k8s.btn_browse_kc":     "Browse...",
		"k8s.ns_preset_default": "default",
		"k8s.ns_preset_system":  "kube-system",
		"k8s.btn_pod_pf":        "Forward Port",
		"k8s.btn_svc_pf":        "Forward to Local",
		"k8s.pf_detected_ports": "Detected Ports:",
		"k8s.pf_copy_addr":      "Copy Address",
		"k8s.err_svc_no_pod":    "No running Pod matched this Service in namespace %s.",

		// Server BMC / Redfish / IPMI human ergonomics
		"ipmi.custom_ports_toggle": "Custom Ports (443 / 623)",
		"ipmi.user_presets":        "Common Accounts:",
		"ipmi.btn_pick_local_iso":  "Mount Local ISO...",
		"ipmi.vmedia_local_hosted": "Hosting local ISO for BMC: %s",

		// KVM New Connection manual override toggle
		"kvm.manual_vm_toggle": "Enter VM Name Manually",
	})

	mergeUX("zh-CN", map[string]string{
		// ADB & OpenHarmony HDC human ergonomics
		"hdc.usb_plug_hint":       "USB 插上即可直接连接（等同 hdc shell），无需填写网络地址或手动枚举设备。",
		"adb.ssh_auto_chip":       "自动连接远端首台设备 (默认)",
		"adb.btn_scan_remote_ssh": "扫描远端设备",
		"adb.runas_pick_app":      "选择已安装应用",
		"adb.runas_load_apps":     "读取设备应用列表",
		"adb.runas_custom_toggle": "手动输入包名",
		"adb.runas_no_apps":       "暂未读取到用户应用，可点击读取或手动填写",
		"adb.fwd_dir_lbl":         "转发方向",
		"adb.fwd_local_lbl":       "本机端口",
		"adb.fwd_local_ph":        "端口号 (如 8080，填 0 自动分配)",
		"adb.fwd_target_type":     "目标类型",
		"adb.fwd_type_tcp":        "TCP 端口",
		"adb.fwd_type_abstract":   "应用 Socket (无需前缀)",
		"adb.fwd_type_filesystem": "Unix 套接字路径",
		"adb.fwd_remote_lbl":      "设备端口 / 名称",
		"adb.fwd_remote_ph":       "端口号 (如 8080)",
		"adb.fwd_remote_sock_ph":  "名称 (如 chrome_devtools_remote)",
		"adb.fwd_common_ports":    "常用调试端口:",
		"adb.fwd_copy_local":      "复制本地地址",
		"adb.screen_quality":      "远端画面质量",
		"adb.qual_auto":           "智能自适应 (USB 1080p / 无线 720p)",
		"adb.qual_smooth":         "流畅 720p",
		"adb.qual_hd":             "高清 1080p",
		"adb.qual_ultra":          "原画",

		// Kubernetes human ergonomics
		"k8s.btn_browse_kc":     "浏览…",
		"k8s.ns_preset_default": "default",
		"k8s.ns_preset_system":  "kube-system",
		"k8s.btn_pod_pf":        "端口转发",
		"k8s.btn_svc_pf":        "转发到本地",
		"k8s.pf_detected_ports": "检测到容器端口:",
		"k8s.pf_copy_addr":      "复制地址",
		"k8s.err_svc_no_pod":    "在命名空间 %s 中未找到该服务关联的运行中 Pod。",

		// Server BMC / Redfish / IPMI human ergonomics
		"ipmi.custom_ports_toggle": "自定义端口 (默认 443 / 623)",
		"ipmi.user_presets":        "常用默认账号:",
		"ipmi.btn_pick_local_iso":  "选择本地 ISO 一键挂载…",
		"ipmi.vmedia_local_hosted": "已通过本机临时流式服务挂载 ISO: %s",

		// KVM New Connection manual override toggle
		"kvm.manual_vm_toggle": "手动填写虚拟机名称",
	})

	mergeUX("zh-TW", map[string]string{
		// ADB & OpenHarmony HDC human ergonomics
		"hdc.usb_plug_hint":       "USB 插上即可直接連線（等同 hdc shell），無需填寫網路位址或手動列舉裝置。",
		"adb.ssh_auto_chip":       "自動連線遠端首台裝置 (預設)",
		"adb.btn_scan_remote_ssh": "掃描遠端裝置",
		"adb.runas_pick_app":      "選擇已安裝應用",
		"adb.runas_load_apps":     "讀取裝置應用清單",
		"adb.runas_custom_toggle": "手動輸入套件名",
		"adb.runas_no_apps":       "暫未讀取到使用者應用，可點擊讀取或手動填寫",
		"adb.fwd_dir_lbl":         "轉發方向",
		"adb.fwd_local_lbl":       "本機連接埠",
		"adb.fwd_local_ph":        "連接埠號 (如 8080，填 0 自動分配)",
		"adb.fwd_target_type":     "目標類型",
		"adb.fwd_type_tcp":        "TCP 連接埠",
		"adb.fwd_type_abstract":   "應用 Socket (免前綴)",
		"adb.fwd_type_filesystem": "Unix Socket 路徑",
		"adb.fwd_remote_lbl":      "裝置連接埠 / 名稱",
		"adb.fwd_remote_ph":       "連接埠號 (如 8080)",
		"adb.fwd_remote_sock_ph":  "名稱 (如 chrome_devtools_remote)",
		"adb.fwd_common_ports":    "常用調試連接埠:",
		"adb.fwd_copy_local":      "複製本機位址",
		"adb.screen_quality":      "遠端畫面品質",
		"adb.qual_auto":           "智慧自適應 (USB 1080p / 無線 720p)",
		"adb.qual_smooth":         "流暢 720p",
		"adb.qual_hd":             "高畫質 1080p",
		"adb.qual_ultra":          "原畫",

		// Kubernetes human ergonomics
		"k8s.btn_browse_kc":     "瀏覽…",
		"k8s.ns_preset_default": "default",
		"k8s.ns_preset_system":  "kube-system",
		"k8s.btn_pod_pf":        "連接埠轉發",
		"k8s.btn_svc_pf":        "轉發到本機",
		"k8s.pf_detected_ports": "偵測到容器連接埠:",
		"k8s.pf_copy_addr":      "複製位址",
		"k8s.err_svc_no_pod":    "在命名空間 %s 中未找到該服務關聯的執行中 Pod。",

		// Server BMC / Redfish / IPMI human ergonomics
		"ipmi.custom_ports_toggle": "自訂連接埠 (預設 443 / 623)",
		"ipmi.user_presets":        "常用預設帳號:",
		"ipmi.btn_pick_local_iso":  "選擇本機 ISO 一鍵掛載…",
		"ipmi.vmedia_local_hosted": "已透過本機臨時串流服務掛載 ISO: %s",

		// KVM New Connection manual override toggle
		"kvm.manual_vm_toggle": "手動填寫虛擬機名稱",
	})

	mergeUX("ja", map[string]string{
		// ADB & OpenHarmony HDC human ergonomics
		"hdc.usb_plug_hint":       "USB を接続するだけで即座に接続可能（hdc shell と同等）— IP やデバイス列挙は不要です。",
		"adb.ssh_auto_chip":       "リモート最初の端末を自動選択 (既定)",
		"adb.btn_scan_remote_ssh": "リモート端末をスキャン",
		"adb.runas_pick_app":      "インストール済みアプリを選択",
		"adb.runas_load_apps":     "アプリ一覧を取得",
		"adb.runas_custom_toggle": "パッケージ名を手入力",
		"adb.runas_no_apps":       "ユーザーアプリが未取得です。取得ボタンを押すか手入力してください",
		"adb.fwd_dir_lbl":         "転送方向",
		"adb.fwd_local_lbl":       "ローカルポート",
		"adb.fwd_local_ph":        "ポート番号 (例: 8080、0=自動割当)",
		"adb.fwd_target_type":     "ターゲット種別",
		"adb.fwd_type_tcp":        "TCP ポート",
		"adb.fwd_type_abstract":   "アプリ Socket (Abstract)",
		"adb.fwd_type_filesystem": "Unix ソケットパス",
		"adb.fwd_remote_lbl":      "端末ポート / 名前",
		"adb.fwd_remote_ph":       "ポート番号 (例: 8080)",
		"adb.fwd_remote_sock_ph":  "ソケット名 (例: chrome_devtools_remote)",
		"adb.fwd_common_ports":    "よく使うポート:",
		"adb.fwd_copy_local":      "ローカルアドレスをコピー",
		"adb.screen_quality":      "画面画質",
		"adb.qual_auto":           "自動 (USB 1080p / 無線 720p)",
		"adb.qual_smooth":         "軽量 720p",
		"adb.qual_hd":             "高画質 1080p",
		"adb.qual_ultra":          "最高画質",

		// Kubernetes human ergonomics
		"k8s.btn_browse_kc":     "参照…",
		"k8s.ns_preset_default": "default",
		"k8s.ns_preset_system":  "kube-system",
		"k8s.btn_pod_pf":        "ポート転送",
		"k8s.btn_svc_pf":        "ローカルへ転送",
		"k8s.pf_detected_ports": "検出ポート:",
		"k8s.pf_copy_addr":      "アドレスをコピー",
		"k8s.err_svc_no_pod":    "名前空間 %s にこのサービスに対応する実行中 Pod が見つかりません。",

		// Server BMC / Redfish / IPMI human ergonomics
		"ipmi.custom_ports_toggle": "カスタムポート (既定 443 / 623)",
		"ipmi.user_presets":        "既定アカウント候補:",
		"ipmi.btn_pick_local_iso":  "ローカル ISO をマウント…",
		"ipmi.vmedia_local_hosted": "ローカル ISO を一時配信してマウント中: %s",

		// KVM New Connection manual override toggle
		"kvm.manual_vm_toggle": "VM 名を手入力",
	})
}
