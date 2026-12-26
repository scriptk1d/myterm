// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1

/**
 * @file i18n_v260_elevation.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for cross-platform least-privilege
 *        TUN elevation (Linux setcap / pkexec / sudo) and Windows Wintun auto-provisioning modals.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"wg.keepalive_lbl":           {"保活心跳 Keepalive (秒)", "保活心跳 Keepalive (秒)", "PersistentKeepalive (s)", "Keepalive 間隔 (秒)"},
		"wg.expose_local_lbl":        {"允许组网节点访问本机服务端口", "允許組網節點存取本機服務連接埠", "Expose Local Host Ports to Mesh", "メッシュへローカルポートを公開"},
		"wg.cli_edit_params":         {"参数配置", "參數設定", "Parameters", "パラメータ設定"},
		"wg.cli_save_params":         {"保存并应用", "儲存並套用", "Save & Apply", "保存して適用"},
		"wg.cli_endpoint_lbl":        {"远端端点 Endpoint", "遠端端點 Endpoint", "Remote Endpoint", "エンドポイント"},
		"wg.cli_allowed_ips_lbl":     {"路由网段 AllowedIPs", "路由網段 AllowedIPs", "AllowedIPs Routes", "AllowedIPs ルート"},
		"wg.scope_tun_pending":       {"系统 TUN (待授权)", "系統 TUN (待授權)", "System TUN (Fallback)", "システム TUN (権限待ち)"},
		// Wintun Auto-Provisioning Modal (Windows)
		"wintun.title":             {"缺少 Wintun 虚拟网卡驱动", "缺少 Wintun 虛擬網卡驅動", "Wintun Driver Required", "Wintun ドライバーが必要です"},
		"wintun.subtitle":          {"Windows 系统级 TUN 模式需要官方签名的 wintun.dll，应用将自动校验 SHA-256 并安装到程序目录。", "Windows 系統級 TUN 模式需要官方簽署的 wintun.dll，應用程式將自動校驗 SHA-256 並安裝至程式目錄。", "Windows System TUN mode requires the signed wintun.dll driver. myterm verifies SHA-256 and installs it beside the executable.", "Windows システム TUN モードには署名済み wintun.dll が必要です。SHA-256 を検証し実行ファイル横に配置します。"},
		"wintun.version_lbl":       {"最新版本", "最新版本", "Latest Version", "最新バージョン"},
		"wintun.arch_lbl":          {"目标架构", "目標架構", "Target Architecture", "対象アーキテクチャ"},
		"wintun.source_lbl":        {"官方来源", "官方來源", "Official Source", "公式ソース"},
		"wintun.sha_lbl":           {"SHA-256 校验值", "SHA-256 校驗值", "SHA-256 Digest", "SHA-256 チェックサム"},
		"wintun.dl_progress_fmt":   {"正在下载 %d%% (%s / %s)", "正在下載 %d%% (%s / %s)", "Downloading %d%% (%s / %s)", "ダウンロード中 %d%% (%s / %s)"},
		"wintun.btn_download":      {"一键下载并补全 wintun.dll", "一鍵下載並補齊 wintun.dll", "Download & Install wintun.dll", "wintun.dll を自動ダウンロード・配置"},
		"wintun.btn_downloading":   {"正在下载并校验...", "正在下載並校驗...", "Downloading & Verifying...", "ダウンロード・検証中..."},
		"wintun.btn_local":         {"手动选择本地 wintun.dll / .zip", "手動選擇本機 wintun.dll / .zip", "Install Local wintun.dll / .zip", "ローカルの wintun.dll / .zip を選択"},
		"wintun.local_path_ph":     {"输入本地 wintun.dll 或 wintun-*.zip 路径", "輸入本機 wintun.dll 或 wintun-*.zip 路徑", "Path to local wintun.dll or wintun-*.zip", "ローカルの wintun.dll または zip のパス"},
		"wintun.btn_apply_local":   {"安装", "安裝", "Install", "適用"},
		"wintun.btn_cancel":        {"取消", "取消", "Cancel", "キャンセル"},
		"wintun.install_ok_fmt":    {"wintun.dll 已安装：%s", "wintun.dll 已安裝：%s", "wintun.dll installed at %s", "wintun.dll を配置しました: %s"},
		"wintun.uac_needed_notice": {"程序目录受保护，正在请求 Windows UAC 管理员权限完成安装...", "程式目錄受保護，正在請求 Windows UAC 管理員權限完成安裝...", "Application directory is protected; requesting Windows UAC to install wintun.dll...", "実行ディレクトリが保護されているため、UAC 昇格で配置しています..."},
		"wintun.fallback_tag":      {"离线默认版本", "離線預設版本", "Pinned Fallback", "オフライン既定版"},

		// Linux Least-Privilege TUN Authorization Modal (setcap cap_net_admin+ep)
		"lintun.title":             {"Linux TUN 最小权限授权 (CAP_NET_ADMIN)", "Linux TUN 最小權限授權 (CAP_NET_ADMIN)", "Linux TUN Least-Privilege Authorization", "Linux TUN 最小権限承認 (CAP_NET_ADMIN)"},
		"lintun.subtitle":          {"仅向 myterm 可执行文件授予 cap_net_admin+ep 能力（无需以 root 运行主程序）。Linux 文件能力在下次 execve 启动时生效。", "僅向 myterm 執行檔授予 cap_net_admin+ep 能力（無需以 root 執行主程式）。Linux 檔案能力於下次 execve 啟動時生效。", "Grants only cap_net_admin+ep to the myterm binary (no root GUI). Linux file capabilities take effect on the next execve launch.", "myterm 実行ファイルに cap_net_admin+ep のみ付与します（root 起動不要）。Linux ファイル権限は次回起動時に有効になります。"},
		"lintun.target_lbl":        {"目标程序", "目標程式", "Target Binary", "対象バイナリ"},
		"lintun.cmd_lbl":           {"授权命令", "授權命令", "Capability Command", "実行コマンド"},
		"lintun.pw_lbl":            {"sudo 密码（仅内存传输，不落盘）", "sudo 密碼（僅記憶體傳輸，不落盤）", "sudo password (memory-only, never stored)", "sudo パスワード（メモリ内のみ使用）"},
		"lintun.pw_ph":             {"输入当前用户密码，或直接使用下方 Polkit 图形授权", "輸入目前使用者密碼，或直接使用下方 Polkit 圖形授權", "Enter password, or click Graphical Polkit (pkexec) below", "パスワードを入力、または下の Polkit 認証を使用"},
		"lintun.btn_sudo":          {"通过 sudo 授权", "透過 sudo 授權", "Authorize with sudo", "sudo で付与"},
		"lintun.btn_pkexec":        {"图形授权 (pkexec)", "圖形授權 (pkexec)", "Graphical Auth (pkexec)", "GUI 認証 (pkexec)"},
		"lintun.btn_relaunch":      {"已授权，立即重启生效", "已授權，立即重啟生效", "Authorized — Relaunch Now", "付与完了・今すぐ再起動"},
		"lintun.btn_cancel":        {"稍后再说", "稍後再說", "Later", "後で"},
		"lintun.granted_notice":    {"已成功授予 cap_net_admin+ep！请点击“立即重启生效”让当前会话立即获得系统 TUN 权限。", "已成功授予 cap_net_admin+ep！請點擊「立即重啟生效」讓目前工作階段立即獲得系統 TUN 權限。", "cap_net_admin+ep granted! Click Relaunch Now so this session immediately gains System TUN capability.", "cap_net_admin+ep を付与しました。「今すぐ再起動」で現在のセッションに反映されます。"},
		"lintun.err_empty_pw":      {"请输入 sudo 密码，或点击“图形授权 (pkexec)”。", "請輸入 sudo 密碼，或點擊「圖形授權 (pkexec)」。", "Enter your sudo password or click Graphical Auth (pkexec).", "sudo パスワードを入力するか GUI 認証 (pkexec) をクリックしてください。"},
		"lintun.appimage_warn":     {"检测到 AppImage/临时挂载路径，文件系统不支持持久化 setcap，请安装到本地磁盘或使用应用级代理模式。", "偵測到 AppImage/暫時掛載路徑，檔案系統不支援持久化 setcap，請安裝至本機磁碟或使用應用級代理模式。", "AppImage/temporary mount detected: setcap cannot persist on FUSE mounts. Install to local disk or use App-Scoped mode.", "AppImage / 一時マウントを検出しました。FUSE 上では setcap が永続化できないため、ローカル配置またはアプリ限定モードをご利用ください。"},
		"lintun.win_uac_op_fmt":    {"启动 WireGuard 系统 TUN 网卡 (%s)", "啟動 WireGuard 系統 TUN 網卡 (%s)", "Create WireGuard System TUN (%s)", "WireGuard システム TUN を作成 (%s)"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
