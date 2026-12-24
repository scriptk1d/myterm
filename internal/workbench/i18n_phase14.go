/**
 * @file i18n_phase14.go
 * @brief Multi-language UI catalog entries (zh-CN, en, zh-TW, ja) for remote target serial interaction,
 *        serial hardware device picker, IDE LSP cursor-following completion popup, hierarchical snippet folders,
 *        and cross-panel UI workflow linkages.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeCatalog := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeCatalog("zh-CN", map[string]string{
		// Remote Serial & Interactive Serial Port Hardware Picker
		"serial.target_host":        "串口所在目标主机",
		"serial.target_local":       "本地主机 (Local Workstation)",
		"serial.target_custom_ssh":  "连接新的远程 SSH 主机串口…",
		"serial.use_sudo":           "使用 sudo 权限访问远程串口设备",
		"serial.hw_list_title":      "检测到的串口与关联硬件设备（点击直接选择）",
		"serial.refresh_ports":      "刷新串口",
		"serial.probing_ports":      "正在扫描串口与关联 USB/UART 硬件设备…",
		"serial.no_ports_found":     "当前目标未枚举到物理串口，可连接设备后点击刷新或展开下方手动路径",
		"serial.manual_toggle":      "手动指定 / 虚拟串口路径",
		"serial.manual_ph":          "例如 /tmp/vtty0、/dev/ttyUSB0 或 COM3",
		"serial.selected_badge":     "已选",
		"serial.remote_ssh_host":    "远程 SSH 主机地址",
		"serial.remote_ssh_port":    "SSH 端口",
		"serial.remote_ssh_user":    "SSH 用户名",
		"serial.remote_ssh_pass":    "SSH 密码（密钥登录可留空）",
		"menu.open_remote_serial":   "连接此主机上的远程串口…",
		"host.open_remote_serial":   "远程串口",
		"host.remote_serial_tip":    "枚举并连接此远程主机上的物理/USB 串口设备",

		// IDE LSP Cursor-Following Completion Popup
		"lsp.header_badge":          "LSP 补全",
		"lsp.nav_hint":              "↑↓ 选择 · Tab / Alt+Enter 补全 · Esc 关闭",
		"lsp.kind_hist":             "历史",
		"lsp.kind_snip":             "片段",

		// Folder-Organized Comprehensive Input Snippet Library
		"snippet.filter_ph":         "筛选片段名称、/触发词、文件夹或命令…",
		"snippet.new_folder":        "新建片段文件夹",
		"snippet.new_item":          "新建片段",
		"snippet.edit_item":         "编辑片段与文件夹…",
		"snippet.duplicate":         "复制片段副本",
		"snippet.paste_only":        "仅填入终端/发送栏（不自动回车）",
		"snippet.move_folder":       "移动到片段文件夹",
		"snippet.move_root":         "移出文件夹（根目录）",
		"snippet.new_here":          "在此文件夹新建片段…",
		"snippet.dlg_create_title":  "新建输入片段",
		"snippet.dlg_edit_title":    "编辑输入片段",
		"snippet.dlg_subtitle":      "支持多级文件夹归类、LSP 光标触发词补全、Hex/文本多行脚本以及 {{变量=默认值}} 参数模板。",
		"snippet.lbl_name":          "片段显示名称",
		"snippet.lbl_name_ph":       "例如：查看监听端口 / U-Boot 启动参数",
		"snippet.lbl_folder":        "所属片段文件夹（支持多级路径如 串口调试/AT指令）",
		"snippet.lbl_folder_ph":     "留空为根目录，或输入/选择文件夹…",
		"snippet.lbl_trigger":       "LSP 快捷触发词（在终端输入时自动跟随光标提示）",
		"snippet.lbl_trigger_ph":    "例如：ports、dstats、at-ver、uboot",
		"snippet.lbl_desc":          "备注说明（可选）",
		"snippet.lbl_desc_ph":       "简短描述用途或协议说明…",
		"snippet.lbl_mode":          "数据格式",
		"snippet.lbl_eol":           "行尾结束符",
		"snippet.lbl_autosend":      "点击后直接发送执行（关闭则仅填入不回车）",
		"snippet.lbl_payload":       "片段内容（支持多行脚本或 {{host}} / {{port=8080}} 动态参数）",
		"snippet.folder_create_ttl": "新建片段文件夹",
		"snippet.folder_rename_ttl": "重命名片段文件夹",
		"snippet.var_dlg_title":     "填写片段模板参数",
		"snippet.var_dlg_sub":       "此片段包含动态参数占位符，确认后将自动替换并发送至当前会话：",
		"snippet.var_run_btn":       "替换参数并发送",
		"snippet.save_from_term":    "将选中/当前输入保存为片段…",
		"snippet.insert_menu":       "插入输入片段",
		"snippet.empty_hint":        "暂无匹配片段，点击右上角 + 创建片段或文件夹",

		// Cross-Feature UI Linkages
		"filer.cd_terminal":         "终端跳转至此目录 (cd)",
		"ops.forward_port_ssh":      "通过 SSH 本地转发容器端口 (-L)",
		"ops.connect_db_direct":     "在数据工作台中直连此容器服务",
	})

	mergeCatalog("en", map[string]string{
		// Remote Serial & Interactive Serial Port Hardware Picker
		"serial.target_host":        "Serial Target Host",
		"serial.target_local":       "Local Workstation",
		"serial.target_custom_ssh":  "Connect Serial on New Remote SSH Host…",
		"serial.use_sudo":           "Access remote serial device with sudo",
		"serial.hw_list_title":      "Detected Serial Ports & Associated Hardware (Click to Select)",
		"serial.refresh_ports":      "Refresh Ports",
		"serial.probing_ports":      "Enumerating serial ports & USB/UART hardware…",
		"serial.no_ports_found":     "No physical UART detected on target; plug in device and Refresh, or expand custom path below",
		"serial.manual_toggle":      "Custom / Virtual PTY Device Path",
		"serial.manual_ph":          "e.g. /tmp/vtty0, /dev/ttyUSB0, or COM3",
		"serial.selected_badge":     "SELECTED",
		"serial.remote_ssh_host":    "Remote SSH Host",
		"serial.remote_ssh_port":    "SSH Port",
		"serial.remote_ssh_user":    "SSH Username",
		"serial.remote_ssh_pass":    "SSH Password (Optional for Key Auth)",
		"menu.open_remote_serial":   "Open Remote Serial Port on This Host…",
		"host.open_remote_serial":   "Remote Serial",
		"host.remote_serial_tip":    "Enumerate & connect to physical/USB UARTs attached to this remote server",

		// IDE LSP Cursor-Following Completion Popup
		"lsp.header_badge":          "LSP Suggest",
		"lsp.nav_hint":              "↑↓ Select · Tab / Alt+Enter Accept · Esc Close",
		"lsp.kind_hist":             "HIST",
		"lsp.kind_snip":             "SNIP",

		// Folder-Organized Comprehensive Input Snippet Library
		"snippet.filter_ph":         "Filter snippets by name, /trigger, folder, or command…",
		"snippet.new_folder":        "New Snippet Folder",
		"snippet.new_item":          "New Snippet",
		"snippet.edit_item":         "Edit Snippet & Folder…",
		"snippet.duplicate":         "Duplicate Snippet",
		"snippet.paste_only":        "Stage Without Sending Enter",
		"snippet.move_folder":       "Move to Snippet Folder",
		"snippet.move_root":         "Move Out of Folder (Root)",
		"snippet.new_here":          "New Snippet in Folder…",
		"snippet.dlg_create_title":  "Create Input Snippet",
		"snippet.dlg_edit_title":    "Edit Input Snippet",
		"snippet.dlg_subtitle":      "Organize snippets in nested folders with LSP cursor triggers, Hex/Text payloads, and {{var=default}} parameters.",
		"snippet.lbl_name":          "Snippet Display Name",
		"snippet.lbl_name_ph":       "e.g. Listening Ports / U-Boot Bootargs",
		"snippet.lbl_folder":        "Snippet Folder (Supports nested paths like UART/AT-Commands)",
		"snippet.lbl_folder_ph":     "Leave blank for Root, or enter/pick folder…",
		"snippet.lbl_trigger":       "LSP Trigger Keyword (Follows terminal cursor while typing)",
		"snippet.lbl_trigger_ph":    "e.g. ports, dstats, at-ver, uboot",
		"snippet.lbl_desc":          "Description (Optional)",
		"snippet.lbl_desc_ph":       "Short usage or protocol note…",
		"snippet.lbl_mode":          "Payload Format",
		"snippet.lbl_eol":           "Line Ending",
		"snippet.lbl_autosend":      "Execute immediately on click (Uncheck to stage/paste without Enter)",
		"snippet.lbl_payload":       "Snippet Payload (Supports multi-line scripts & {{host}} / {{port=8080}} variables)",
		"snippet.folder_create_ttl": "Create Snippet Folder",
		"snippet.folder_rename_ttl": "Rename Snippet Folder",
		"snippet.var_dlg_title":     "Fill Snippet Template Variables",
		"snippet.var_dlg_sub":       "Populate dynamic placeholders before dispatching to the active session:",
		"snippet.var_run_btn":       "Apply & Send",
		"snippet.save_from_term":    "Save Selection / Input as Snippet…",
		"snippet.insert_menu":       "Insert Input Snippet",
		"snippet.empty_hint":        "No matching snippets — click + above to create a snippet or folder",

		// Cross-Feature UI Linkages
		"filer.cd_terminal":         "cd Active Terminal to This Directory",
		"ops.forward_port_ssh":      "Forward Container Port via SSH (-L)",
		"ops.connect_db_direct":     "Open Container Service in Data Studio",
	})

	mergeCatalog("zh-TW", map[string]string{
		"serial.target_host":        "序列埠所在目標主機",
		"serial.target_local":       "本機 (Local Workstation)",
		"serial.hw_list_title":      "偵測到的序列埠與關聯硬體設備（點擊選擇）",
		"serial.refresh_ports":      "重新整理序列埠",
		"menu.open_remote_serial":   "連線此主機上的遠端序列埠…",
		"host.open_remote_serial":   "遠端序列埠",
		"lsp.header_badge":          "LSP 補全",
		"lsp.nav_hint":              "↑↓ 選擇 · Tab / Alt+Enter 補全 · Esc 關閉",
		"lsp.kind_hist":             "歷史",
		"lsp.kind_snip":             "片段",
		"snippet.new_folder":        "新建片段資料夾",
		"snippet.new_item":          "新建片段",
		"snippet.insert_menu":       "插入輸入片段",
		"filer.cd_terminal":         "終端跳轉至此目錄 (cd)",
	})

	mergeCatalog("ja", map[string]string{
		"serial.target_host":        "シリアル対象ホスト",
		"serial.target_local":       "ローカルホスト (Local)",
		"serial.hw_list_title":      "検出されたシリアルポートと関連デバイス（クリックで選択）",
		"serial.refresh_ports":      "ポート更新",
		"menu.open_remote_serial":   "このホストのリモートシリアルに接続…",
		"host.open_remote_serial":   "リモートUART",
		"lsp.header_badge":          "LSP 補完",
		"lsp.nav_hint":              "↑↓ 選択 · Tab / Alt+Enter 確定 · Esc 閉じる",
		"lsp.kind_hist":             "履歴",
		"lsp.kind_snip":             "スニペット",
		"snippet.new_folder":        "新規スニペットフォルダ",
		"snippet.new_item":          "新規スニペット",
		"snippet.insert_menu":       "スニペットを挿入",
		"filer.cd_terminal":         "端末をこのディレクトリへ移動 (cd)",
	})
}
