/**
 * @file i18n_v144.go
 * @brief Four-locale UI translations (`zh-CN`, `zh-TW`, `en`, `ja`) for `myterm v1.44.0`
 *        covering the MyDesk single-session / multi-viewer concurrency toggle, full-host vs sandboxed
 *        E2EE VFS root controls, top-level Host OS vs Stream resolution menu headers, and Filer permission diagnostics.
 * @ingroup workbench
 */
package workbench

func init() {
	registerExtraTranslations(map[string]map[string]string{
		"zh-CN": {
			"mydesk.allow_multi_viewers":   "允许多个客户端同时连接远控 (关闭则仅限单连接独占)",
			"mydesk.shared_dir_full_ph":    "留空则访问主目录与全部磁盘；填写路径则限制在指定目录沙箱",
			"mydesk.btn_sandbox_dir":       "沙箱目录",
			"mydesk.btn_full_disk":         "主目录/全盘",
			"desk.mydesk_res_host_header":  "切换远端桌面系统分辨率 (Host OS)",
			"desk.mydesk_res_stream_header": "传输画面流缩放 (不改远端桌面)",
			"desk.mydesk_host_res_err":     "切换远端分辨率失败: %s",
			"filer.err_mydesk_vfs_disabled": "远端被控端尚未开启文件传输权限（请在被控端勾选「允许加密文件传输」或审批时点击「允许控制+文件」）",
			"filer.empty_dir_hint":         "当前目录为空",
			"filer.retry_btn":              "重试刷新",
		},
		"zh-TW": {
			"mydesk.allow_multi_viewers":   "允許多個用戶端同時連線遠控 (關閉則僅限單連線獨佔)",
			"mydesk.shared_dir_full_ph":    "留空則存取主目錄與全部磁碟；填寫路徑則限制於指定目錄沙箱",
			"mydesk.btn_sandbox_dir":       "沙箱目錄",
			"mydesk.btn_full_disk":         "主目錄/全碟",
			"desk.mydesk_res_host_header":  "切換遠端桌面系統解析度 (Host OS)",
			"desk.mydesk_res_stream_header": "傳輸畫面流縮放 (不改遠端桌面)",
			"desk.mydesk_host_res_err":     "切換遠端解析度失敗: %s",
			"filer.err_mydesk_vfs_disabled": "遠端被控端尚未開啟檔案傳輸權限（請在被控端勾選「允許加密檔案傳輸」或審批時點擊「允許控制+檔案」）",
			"filer.empty_dir_hint":         "目前目錄為空",
			"filer.retry_btn":              "重試重新整理",
		},
		"en": {
			"mydesk.allow_multi_viewers":   "Allow multiple simultaneous remote connections (uncheck for exclusive single session)",
			"mydesk.shared_dir_full_ph":    "Leave empty for full Home & drives; set folder path to confine VFS sandbox",
			"mydesk.btn_sandbox_dir":       "Sandbox",
			"mydesk.btn_full_disk":         "Home/Disks",
			"desk.mydesk_res_host_header":  "Switch Remote Host Display Resolution",
			"desk.mydesk_res_stream_header": "Stream Scaling Resolution (Keep Host OS)",
			"desk.mydesk_host_res_err":     "Remote resolution switch failed: %s",
			"filer.err_mydesk_vfs_disabled": "Remote file transfer is disabled by the MyDesk Host (enable 'Allow E2EE File Transfer' or approve 'Control + Files' on the host)",
			"filer.empty_dir_hint":         "This folder is empty",
			"filer.retry_btn":              "Retry",
		},
		"ja": {
			"mydesk.allow_multi_viewers":   "複数クライアントの同時リモート接続を許可 (オフで単一セッション排他)",
			"mydesk.shared_dir_full_ph":    "空欄でホームと全ドライブを許可、パス指定でフォルダ内にサンドボックス制限",
			"mydesk.btn_sandbox_dir":       "隔離フォルダ",
			"mydesk.btn_full_disk":         "ホーム/全盤",
			"desk.mydesk_res_host_header":  "リモートOS画面解像度を切替",
			"desk.mydesk_res_stream_header": "ストリーム転送解像度 (OS解像度維持)",
			"desk.mydesk_host_res_err":     "リモート解像度の切替に失敗: %s",
			"filer.err_mydesk_vfs_disabled": "リモート側でファイル転送が無効です（ホスト側で「暗号化ファイル転送を許可」を有効にするか「操作+ファイル」で承認してください）",
			"filer.empty_dir_hint":         "このフォルダは空です",
			"filer.retry_btn":              "再試行",
		},
	})
}
