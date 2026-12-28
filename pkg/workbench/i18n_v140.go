/**
 * @file i18n_v140.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.40.0`:
 *        MyDesk bidirectional file clipboard, Windows UIPI / UAC High-Integrity elevation helper,
 *        Windows Service/Task UAC elevation modal, collapsible separated Status vs Action MyDesk HUD,
 *        selectable listen NIC & LAN UDP broadcast service discovery, Zero-Trust client defaults,
 *        and Process Manager full-command inspector.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV140 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV140("en", map[string]string{
		// Collapsible Separated MyDesk / Desktop HUD Toolbar
		"desk.hud_collapse":         "Collapse",
		"desk.hud_collapse_tip":     "Collapse remote desktop toolbar to maximize viewport area",
		"desk.hud_expand":           "Toolbar",
		"desk.hud_expand_tip":       "Expand remote desktop control toolbar",
		"desk.status_controllable":  "Interactive",
		"desk.status_viewonly":      "View-Only",
		"desk.status_fileclip_on":   "File Clipboard Synced",
		"desk.menu_terminal":        "Remote Shell",
		"desk.menu_terminal_tip":    "Open remote terminal tab, side-by-side split, or quick command bar",
		"desk.menu_syskeys":         "System Keys",
		"desk.menu_syskeys_tip":     "Send Ctrl+Alt+Del, Task Manager, Win key, Alt+Tab, or release stuck modifiers",
		"desk.release_mods":         "Release Stuck Modifier Keys (Ctrl/Alt/Shift/Win)",
		"desk.req_remote_uac":       "Request Remote Windows UAC Admin Control",
		"desk.uipi_alert_banner":    "Remote foreground window (%s) runs as Administrator (Windows UIPI). Click to request UAC elevation so mouse & keyboard can control it.",
		"desk.uipi_btn_elevate":     "Elevate Remote Input (UAC)",
		"desk.uipi_btn_rel_mods":    "Reset Modifiers",
		"desk.uac_ready_badge":      "Admin Input Ready",
		"desk.file_clip_stage_btn":  "Copy Files to Remote",
		"desk.file_clip_staged_fmt": "Copied %d item(s) (%s) to remote clipboard; press Ctrl+V or Paste on remote desktop",

		// MyDesk Zero-Trust, NIC Selector & LAN Broadcast Discovery
		"mydesk.lbl_listen_nic":        "Listen Network Interface",
		"mydesk.nic_all":               "0.0.0.0 (All Interfaces)",
		"mydesk.nic_loopback":          "127.0.0.1 (Loopback Only)",
		"mydesk.zerotrust_hint":        "Zero-Trust Default: Incoming clients require local approval and start untrusted (shell/files disabled unless explicitly granted).",
		"mydesk.btn_approve_view_safe": "View-Only (Safe Default)",
		"mydesk.btn_approve_input":     "Mouse & Keyboard Only",
		"mydesk.btn_approve_files":     "Control + Sandboxed Files",
		"mydesk.uac_host_btn":          "Enable UAC Admin Window Control",
		"mydesk.uac_host_active":       "UAC Admin Window Control Active",
		"mydesk.lan_scan_title":        "LAN Device Discovery (UDP Broadcast)",
		"mydesk.lan_scan_btn":          "Scan LAN",
		"mydesk.lan_scanning":          "Scanning...",
		"mydesk.lan_empty":             "No LAN MyDesk hosts discovered yet (click Scan LAN or connect directly by Device ID).",
		"mydesk.lan_connect_btn":       "Connect",

		// Windows Service / Task / Process UAC Elevation Modal
		"uac.modal_title":       "Windows UAC Administrator Elevation Required",
		"uac.modal_desc":        "The requested Windows operation returned Access Denied (Administrator privileges required). Confirm below to invoke the native Windows UAC prompt and execute with elevated privileges.",
		"uac.lbl_target":        "Target Host",
		"uac.lbl_operation":     "Operation",
		"uac.lbl_error":         "Privilege Details",
		"uac.btn_elevate_run":   "Elevate via Windows UAC & Execute",
		"uac.btn_running":       "Awaiting UAC Confirmation...",
		"uac.btn_cancel":        "Cancel",
		"uac.exec_ok_fmt":       "UAC elevated operation succeeded: %s",
		"uac.ssh_session0_hint": "Remote SSH session runs in non-interactive Session 0 and cannot display a desktop UAC dialog; connect as an Administrator SSH account.",

		// Process Manager Full Command Inspector
		"proc.full_cmd_label": "Full Command / Path",
		"proc.copy_full_cmd":  "Copy Command",
		"proc.copy_exe_path":       "Copy Exe Path",
		"proc.inspector_idle_hint": "Select any process row above to inspect and copy its full untruncated command line and executable path.",

		// Filer Compact Overflow Menu
		"filer.more_tools": "More File & Terminal Tools",
	})

	mergeV140("zh-CN", map[string]string{
		// Collapsible Separated MyDesk / Desktop HUD Toolbar
		"desk.hud_collapse":         "收起工具栏",
		"desk.hud_collapse_tip":     "收起顶部工具栏，仅保留极简状态条以最大化远程桌面视野",
		"desk.hud_expand":           "展开工具栏",
		"desk.hud_expand_tip":       "展开远程桌面分类操作工具栏",
		"desk.status_controllable":  "可操控",
		"desk.status_viewonly":      "只读观看",
		"desk.status_fileclip_on":   "文件剪贴板已就绪",
		"desk.menu_terminal":        "远程终端",
		"desk.menu_terminal_tip":    "打开远程终端标签页、右侧并排分屏终端或快捷命令栏",
		"desk.menu_syskeys":         "系统按键",
		"desk.menu_syskeys_tip":     "发送 Ctrl+Alt+Del、任务管理器、Win 键、Alt+Tab 或释放卡住的修饰键",
		"desk.release_mods":         "释放修饰键 (Ctrl/Alt/Shift/Win 防卡键)",
		"desk.req_remote_uac":       "请求远端 UAC 提权 (操控任务管理器/管理员窗口)",
		"desk.uipi_alert_banner":    "远端当前前台窗口 (%s) 为管理员高权限窗口，受 Windows UIPI 隔离保护。请点击右侧提权以继续鼠键操控。",
		"desk.uipi_btn_elevate":     "请求远端 UAC 提权操控",
		"desk.uipi_btn_rel_mods":    "重置修饰键",
		"desk.uac_ready_badge":      "管理员窗口可操控",
		"desk.file_clip_stage_btn":  "复制文件到远端",
		"desk.file_clip_staged_fmt": "已同步 %d 项文件(%s)至远端系统剪贴板，可直接在远端桌面或文件夹按 Ctrl+V 粘贴",

		// MyDesk Zero-Trust, NIC Selector & LAN Broadcast Discovery
		"mydesk.lbl_listen_nic":        "选择监听网卡接口",
		"mydesk.nic_all":               "0.0.0.0 (监听全部网卡)",
		"mydesk.nic_loopback":          "127.0.0.1 (仅本机回环)",
		"mydesk.zerotrust_hint":        "零信任安全默认：默认不信任连入客户端（强制本机弹窗审批，默认关闭远程终端与文件写入以防命令/文件注入）。",
		"mydesk.btn_approve_view_safe": "仅观看 (默认安全)",
		"mydesk.btn_approve_input":     "仅允许鼠键控制",
		"mydesk.btn_approve_files":     "允许鼠键 + 沙箱文件",
		"mydesk.uac_host_btn":          "UAC 提权以允许操控任务管理器",
		"mydesk.uac_host_active":       "已具备管理员窗口 (UIPI) 操控权限",
		"mydesk.lan_scan_title":        "局域网服务发现 (UDP 广播探测)",
		"mydesk.lan_scan_btn":          "扫描局域网",
		"mydesk.lan_scanning":          "扫描中...",
		"mydesk.lan_empty":             "暂未发现局域网在线设备（输入 9 位设备 ID 连接时也会自动发送广播包定位局域网主机）",
		"mydesk.lan_connect_btn":       "直连",

		// Windows Service / Task / Process UAC Elevation Modal
		"uac.modal_title":       "需要 Windows UAC 管理员提权",
		"uac.modal_desc":        "当前 Windows 服务/任务操作因权限不足被系统拒绝（拒绝访问 / 错误 5）。点击下方按钮将弹出系统原生 Windows UAC 授权框，以管理员权限完成操作。",
		"uac.lbl_target":        "目标主机",
		"uac.lbl_operation":     "待提权操作",
		"uac.lbl_error":         "权限拦截详情",
		"uac.btn_elevate_run":   "弹窗 UAC 提权执行",
		"uac.btn_running":       "等待 UAC 授权执行中...",
		"uac.btn_cancel":        "取消",
		"uac.exec_ok_fmt":       "已通过 Windows UAC 提权完成操作: %s",
		"uac.ssh_session0_hint": "远程 SSH 会话运行于非交互式 Session 0，无法在远程桌面弹出交互式 UAC 窗口，请改用管理员账户登录 SSH。",

		// Process Manager Full Command Inspector
		"proc.full_cmd_label": "完整命令行与可执行路径",
		"proc.copy_full_cmd":  "复制完整命令",
		"proc.copy_exe_path":       "复制程序路径",
		"proc.inspector_idle_hint": "点击上方任意进程行，即可在此检视并一键复制完整无截断命令行与可执行文件路径。",

		// Filer Compact Overflow Menu
		"filer.more_tools": "更多终端联动与共享工具",
	})

	mergeV140("zh-TW", map[string]string{
		"desk.hud_collapse":         "收起工具列",
		"desk.hud_collapse_tip":     "收起頂部工具列以最大化遠端桌面視野",
		"desk.hud_expand":           "展開工具列",
		"desk.hud_expand_tip":       "展開遠端桌面分類操作工具列",
		"desk.status_controllable":  "可操控",
		"desk.status_viewonly":      "唯讀觀看",
		"desk.status_fileclip_on":   "檔案剪貼簿已就緒",
		"desk.menu_terminal":        "遠端終端機",
		"desk.menu_terminal_tip":    "開啟遠端終端機分頁、右側並排分割或快捷指令列",
		"desk.menu_syskeys":         "系統按鍵",
		"desk.menu_syskeys_tip":     "傳送 Ctrl+Alt+Del、工作管理員、Win 鍵、Alt+Tab 或釋放修飾鍵",
		"desk.release_mods":         "釋放修飾鍵 (Ctrl/Alt/Shift/Win)",
		"desk.req_remote_uac":       "請求遠端 UAC 提權 (操控工作管理員)",
		"desk.uipi_alert_banner":    "遠端前景視窗 (%s) 為系統管理員權限，受 Windows UIPI 保護。請點擊提權以繼續操控。",
		"desk.uipi_btn_elevate":     "請求遠端 UAC 提權操控",
		"desk.uipi_btn_rel_mods":    "重設修飾鍵",
		"desk.uac_ready_badge":      "管理員視窗可操控",
		"desk.file_clip_stage_btn":  "複製檔案至遠端",
		"desk.file_clip_staged_fmt": "已同步 %d 項檔案(%s)至遠端剪貼簿，可直接在遠端按 Ctrl+V 貼上",

		"mydesk.lbl_listen_nic":        "選擇監聽網路卡介面",
		"mydesk.nic_all":               "0.0.0.0 (監聽全部網路卡)",
		"mydesk.nic_loopback":          "127.0.0.1 (僅本機回環)",
		"mydesk.zerotrust_hint":        "零信任安全預設：預設不信任連入用戶端（強制本機審批，預設關閉遠端終端機與檔案寫入）。",
		"mydesk.btn_approve_view_safe": "僅觀看 (預設安全)",
		"mydesk.btn_approve_input":     "僅允許滑鼠鍵盤",
		"mydesk.btn_approve_files":     "允許控制 + 沙箱檔案",
		"mydesk.uac_host_btn":          "UAC 提權以操控工作管理員",
		"mydesk.uac_host_active":       "已具備管理員視窗 (UIPI) 操控權限",
		"mydesk.lan_scan_title":        "區域網路服務探索 (UDP 廣播)",
		"mydesk.lan_scan_btn":          "掃描區網",
		"mydesk.lan_scanning":          "掃描中...",
		"mydesk.lan_empty":             "尚未發現區網設備（輸入 9 位設備 ID 連線時亦會自動廣播定位區網主機）",
		"mydesk.lan_connect_btn":       "直連",

		"uac.modal_title":       "需要 Windows UAC 系統管理員提權",
		"uac.modal_desc":        "目前 Windows 服務或排程操作因權限不足被拒絕（存取被拒 / 錯誤 5）。點擊下方按鈕將彈出 Windows UAC 授權視窗以管理員權限執行。",
		"uac.lbl_target":        "目標主機",
		"uac.lbl_operation":     "待提權操作",
		"uac.lbl_error":         "權限攔截詳情",
		"uac.btn_elevate_run":   "彈窗 UAC 提權執行",
		"uac.btn_running":       "等待 UAC 授權執行中...",
		"uac.btn_cancel":        "取消",
		"uac.exec_ok_fmt":       "已透過 Windows UAC 提權完成操作: %s",
		"uac.ssh_session0_hint": "遠端 SSH 工作階段位於非互動式 Session 0，無法彈出桌面 UAC 視窗，請改用管理員帳號登入 SSH。",

		"proc.full_cmd_label": "完整命令列與執行檔路徑",
		"proc.copy_full_cmd":  "複製完整命令",
		"proc.copy_exe_path":       "複製程式路徑",
		"proc.inspector_idle_hint": "點擊上方任意處理程序列，即可檢視並複製完整命令列與執行檔路徑。",
		"filer.more_tools":    "更多終端機連動與分享工具",
	})

	mergeV140("ja", map[string]string{
		"desk.hud_collapse":         "折りたたむ",
		"desk.hud_collapse_tip":     "ツールバーを折りたたんでリモートデスクトップ表示領域を最大化します",
		"desk.hud_expand":           "ツールバー展開",
		"desk.hud_expand_tip":       "リモートデスクトップ操作ツールバーを展開します",
		"desk.status_controllable":  "操作可能",
		"desk.status_viewonly":      "閲覧専用",
		"desk.status_fileclip_on":   "ファイルクリップボード同期済",
		"desk.menu_terminal":        "リモート端末",
		"desk.menu_terminal_tip":    "リモート端末タブ、右分割端末、またはクイックコマンドを開きます",
		"desk.menu_syskeys":         "システムキー",
		"desk.menu_syskeys_tip":     "Ctrl+Alt+Del、タスクマネージャー、Win キー、Alt+Tab、修飾キー解除",
		"desk.release_mods":         "修飾キー解除 (Ctrl/Alt/Shift/Win)",
		"desk.req_remote_uac":       "リモート UAC 昇格を要求 (タスクマネージャー操作)",
		"desk.uipi_alert_banner":    "リモートの前面ウィンドウ (%s) は管理者権限 (Windows UIPI) で保護されています。UAC 昇格を要求して操作を有効化してください。",
		"desk.uipi_btn_elevate":     "UAC 昇格を要求",
		"desk.uipi_btn_rel_mods":    "修飾キー解除",
		"desk.uac_ready_badge":      "管理者ウィンドウ操作可",
		"desk.file_clip_stage_btn":  "ファイルをリモートへコピー",
		"desk.file_clip_staged_fmt": "%d 件 (%s) をリモートクリップボードへ同期しました (Ctrl+V で貼り付け可能)",

		"mydesk.lbl_listen_nic":        "待受ネットワークインターフェース",
		"mydesk.nic_all":               "0.0.0.0 (全インターフェース)",
		"mydesk.nic_loopback":          "127.0.0.1 (ループバックのみ)",
		"mydesk.zerotrust_hint":        "ゼロトラスト初期設定: 接続クライアントはデフォルトで非信頼（ローカル承認必須・シェル/ファイル転送無効）。",
		"mydesk.btn_approve_view_safe": "閲覧のみ (安全デフォルト)",
		"mydesk.btn_approve_input":     "マウス・キーボードのみ",
		"mydesk.btn_approve_files":     "操作 + サンドボックスファイル",
		"mydesk.uac_host_btn":          "UAC 昇格 (タスクマネージャー操作許可)",
		"mydesk.uac_host_active":       "UAC 管理者ウィンドウ操作有効",
		"mydesk.lan_scan_title":        "LAN デバイス検出 (UDP ブロードキャスト)",
		"mydesk.lan_scan_btn":          "LAN スキャン",
		"mydesk.lan_scanning":          "スキャン中...",
		"mydesk.lan_empty":             "LAN 上の MyDesk ホストはまだ検出されていません（デバイス ID 接続時も自動ブロードキャスト検索を行います）",
		"mydesk.lan_connect_btn":       "接続",

		"uac.modal_title":       "Windows UAC 管理者権限への昇格が必要です",
		"uac.modal_desc":        "Windows サービスまたはタスク操作がアクセス拒否 (エラー 5) されました。下のボタンをクリックすると Windows UAC ダイアログを表示し、管理者権限で再実行します。",
		"uac.lbl_target":        "対象ホスト",
		"uac.lbl_operation":     "実行操作",
		"uac.lbl_error":         "エラー詳細",
		"uac.btn_elevate_run":   "Windows UAC で昇格して実行",
		"uac.btn_running":       "UAC 承認待機中...",
		"uac.btn_cancel":        "キャンセル",
		"uac.exec_ok_fmt":       "UAC 昇格により操作が完了しました: %s",
		"uac.ssh_session0_hint": "リモート SSH は非対話型 Session 0 で実行中のためデスクトップ UAC を表示できません。管理者アカウントで SSH 接続してください。",

		"proc.full_cmd_label": "完全なコマンドライン / 実行パス",
		"proc.copy_full_cmd":  "コマンドをコピー",
		"proc.copy_exe_path":       "パスをコピー",
		"proc.inspector_idle_hint": "上のプロセス行を選択すると、完全なコマンドラインと実行パスを表示・コピーできます。",
		"filer.more_tools":    "その他の端末連携・共有ツール",
	})
}
