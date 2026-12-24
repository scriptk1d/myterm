/**
 * @file i18n_v136.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.36.0`:
 *        Host x Target cross-platform alignment across Packet Analyzer (`dumpcap`/`tshark`),
 *        Tmux WSL guidance, Rsync-to-SFTP Directory Sync fallback, and QuickBar TargetOS smart filtering.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV136 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV136("en", map[string]string{
		"netdiag.local_target_win":    "Local Workstation (Wireshark dumpcap)",
		"netdiag.win_missing_tool":    "Wireshark/Npcap (dumpcap.exe or tshark.exe) was not found on the Windows target. Install Wireshark with Npcap for live capture, or click Open .pcap to analyze an existing capture.",
		"tmux.win_unavailable_note":   "Native Windows does not run POSIX tmux. Select a Linux/macOS host or open an interactive WSL terminal:",
		"tmux.open_wsl_btn":           "Open WSL Terminal",
		"rsync.win_fallback_note":     "Local rsync binary is missing or target is Windows OpenSSH. You can switch directly to built-in pure-Go SFTP Incremental Directory Sync:",
		"rsync.switch_sftp_sync_btn":  "Use Built-in SFTP Sync",
		"filer.chmod_unsupported_msg": "POSIX octal permissions (chmod) are not supported on Windows, S3, or virtual file system targets.",
		"snippet.os_filter_auto":      "OS Match",
		"snippet.os_filter_all":       "All OS",
		"snippet.os_filter_tip":       "Toggle smart TargetOS filtering & pinning (hides incompatible Linux/Windows commands for active tab)",
		"snippet.cross_os_staged":     "Cross-OS command staged without Enter to prevent accidental execution on incompatible shell.",
	})

	mergeV136("zh-CN", map[string]string{
		"netdiag.local_target_win":    "本机网卡抓包 (Wireshark dumpcap)",
		"netdiag.win_missing_tool":    "目标 Windows 未检测到 Wireshark/Npcap (dumpcap.exe 或 tshark.exe)。请安装 Wireshark (勾选 Npcap) 以启用实时抓包，或点击「打开 .pcap」离线分析。",
		"tmux.win_unavailable_note":   "原生 Windows 环境不支持运行 POSIX tmux，可选择 Linux/macOS 会话，或一键进入该主机的 WSL 子系统终端：",
		"tmux.open_wsl_btn":           "打开 WSL 子系统终端",
		"rsync.win_fallback_note":     "当前环境缺少 rsync 可执行程序或目标为 Windows OpenSSH，可一键切换至内置纯 Go SFTP 目录增量同步：",
		"rsync.switch_sftp_sync_btn":  "切换内置 SFTP 目录同步",
		"filer.chmod_unsupported_msg": "当前目标（Windows、S3 对象存储或虚拟文件系统）不支持 POSIX 八进制 chmod 权限修改。",
		"snippet.os_filter_auto":      "按系统过滤",
		"snippet.os_filter_all":       "显示全平台",
		"snippet.os_filter_tip":       "按当前会话目标操作系统自动置顶匹配指令并隐藏跨系统不兼容命令",
		"snippet.cross_os_staged":     "检测到跨系统命令，已安全填入终端提示符（未自动回车执行）。",
	})

	mergeV136("zh-TW", map[string]string{
		"netdiag.local_target_win":    "本機網卡擷取 (Wireshark dumpcap)",
		"netdiag.win_missing_tool":    "目標 Windows 未偵測到 Wireshark/Npcap (dumpcap.exe 或 tshark.exe)。請安裝 Wireshark (含 Npcap) 以啟用即時擷取，或點擊「開啟 .pcap」離線分析。",
		"tmux.win_unavailable_note":   "原生 Windows 環境不支援執行 POSIX tmux，請選擇 Linux/macOS 工作階段，或一鍵進入該主機的 WSL 子系統終端：",
		"tmux.open_wsl_btn":           "開啟 WSL 子系統終端",
		"rsync.win_fallback_note":     "目前環境缺少 rsync 執行檔或目標為 Windows OpenSSH，可一鍵切換至內建純 Go SFTP 目錄增量同步：",
		"rsync.switch_sftp_sync_btn":  "切換內建 SFTP 目錄同步",
		"filer.chmod_unsupported_msg": "目前目標（Windows、S3 物件儲存或虛擬檔案系統）不支援 POSIX 八進位 chmod 權限修改。",
		"snippet.os_filter_auto":      "依系統過濾",
		"snippet.os_filter_all":       "顯示全平台",
		"snippet.os_filter_tip":       "依目前工作階段目標作業系統自動置頂相符指令並隱藏不相容命令",
		"snippet.cross_os_staged":     "偵測到跨系統命令，已安全填入終端提示字元（未自動送出 Enter）。",
	})

	mergeV136("ja", map[string]string{
		"netdiag.local_target_win":    "ローカルキャプチャ (Wireshark dumpcap)",
		"netdiag.win_missing_tool":    "対象の Windows に Wireshark/Npcap (dumpcap.exe / tshark.exe) が見つかりません。Wireshark を導入するか「.pcap を開く」で解析してください。",
		"tmux.win_unavailable_note":   "ネイティブ Windows は POSIX tmux 非対応です。Linux/macOS を選択するか WSL 端末を開いてください：",
		"tmux.open_wsl_btn":           "WSL 端末を開く",
		"rsync.win_fallback_note":     "ローカルに rsync が無いか対象が Windows OpenSSH です。内蔵 SFTP ディレクトリ同期へ切り替え可能です：",
		"rsync.switch_sftp_sync_btn":  "内蔵 SFTP 同期へ切替",
		"filer.chmod_unsupported_msg": "Windows、S3、または仮想ファイルシステムでは POSIX chmod 権限変更はサポートされません。",
		"snippet.os_filter_auto":      "OS 自動適合",
		"snippet.os_filter_all":       "全 OS 表示",
		"snippet.os_filter_tip":       "現在のタブの対象 OS に合わせて互換コマンドのみを表示・上位固定します",
		"snippet.cross_os_staged":     "異なる OS 向けコマンドのため改行を送らず入力欄へステージングしました。",
	})
}
