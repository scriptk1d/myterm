// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v250_six_items.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for:
 *        - Built-in pure-Go Rsync v27 Client, Server Daemon, and VFS File Management
 *        - Popup Long-Text Editor Modal for inline single-line bars and compact multi-line fields
 *        - Remote Desktop Click-to-Capture mouse guard and release controls
 *        - Markdown Notes Studio All-Notes Explorer (standalone general notes + all host notes + GFM tables)
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		// Popup Long-Text Editor Modal
		"popupedit.title":          {"长文本弹窗编辑器", "長文字彈窗編輯器", "Popup Long-Text Editor", "長文ポップアップエディタ"},
		"popupedit.btn":            {"弹窗编辑", "彈窗編輯", "Popup Edit", "ポップアップ編集"},
		"popupedit.btn_lines_fmt":  {"弹窗编辑 (%d 行)", "彈窗編輯 (%d 行)", "Popup Edit (%dL)", "編集 (%d行)"},
		"popupedit.tip":            {"在独立可缩放弹窗中查看或编辑多行长文本，避免挤压主界面视图", "在獨立可縮放彈窗中檢視或編輯多行長文字，避免擠壓主介面視圖", "View or edit multi-line text in a resizable modal without squeezing the viewport", "複数行テキストをリサイズ可能なモーダルで編集"},
		"popupedit.wrap":           {"自动换行", "自動換行", "Word Wrap", "折り返し"},
		"popupedit.copy":           {"复制全文", "複製全文", "Copy All", "全文コピー"},
		"popupedit.paste":          {"粘贴覆盖", "貼上覆蓋", "Paste Replace", "貼り付け置換"},
		"popupedit.clear":          {"清空", "清空", "Clear", "クリア"},
		"popupedit.apply":          {"应用并保存", "套用並儲存", "Apply", "適用"},
		"popupedit.stats_fmt":      {"%d 行 · %d 字符", "%d 行 · %d 字元", "%d lines · %d chars", "%d 行 · %d 文字"},

		// Remote Desktop Click-to-Capture Guard
		"desk.capture_click_hint":  {"点击画面进入鼠标捕捉", "點擊畫面進入滑鼠捕捉", "Click screen to capture mouse", "画面クリックでマウス捕捉"},
		"desk.captured_badge":      {"鼠标已捕捉 (Ctrl+Alt+Esc 释放)", "滑鼠已捕捉 (Ctrl+Alt+Esc 釋放)", "Mouse Captured (Ctrl+Alt+Esc to release)", "マウス捕捉中 (Ctrl+Alt+Esc で解除)"},
		"desk.release_capture":     {"释放鼠标", "釋放滑鼠", "Release Mouse", "マウス解除"},

		// Built-in Pure-Go Rsync Protocol (Client + Server + VFS)
		"rsync.driver_label":       {"rsync (内置纯 Go Rsync v27 增量同步与文件管理)", "rsync (內建純 Go Rsync v27 增量同步與檔案管理)", "rsync (Built-in Pure-Go Rsync v27 Sync & VFS)", "rsync (内蔵 Pure-Go Rsync v27 同期・ファイル管理)"},
		"rsync.tab_client":         {"增量同步与传输客户端", "增量同步與傳輸用戶端", "Sync & Transfer Client", "増分同期クライアント"},
		"rsync.tab_server":         {"内置 Rsync 服务端", "內建 Rsync 伺服器", "Built-in Rsync Server", "内蔵 Rsync サーバー"},
		"rsync.endpoint_mode":      {"传输模式", "傳輸模式", "Transport Mode", "転送モード"},
		"rsync.mode_ssh":           {"SSH 主机同步 (ssh / rsync+ssh)", "SSH 主機同步 (ssh / rsync+ssh)", "SSH Host Sync (ssh / rsync+ssh)", "SSH ホスト同期 (ssh / rsync+ssh)"},
		"rsync.mode_daemon":        {"Rsync 协议直连 (rsync://host:port/mod)", "Rsync 協定直連 (rsync://host:port/mod)", "Rsync Daemon (rsync://host:port/mod)", "Rsync デーモン直結 (rsync://host:port/mod)"},
		"rsync.mode_local":         {"本机目录增量同步", "本機目錄增量同步", "Local Directory Delta Sync", "ローカルフォルダ増分同期"},
		"rsync.daemon_url_lbl":     {"远端 Rsync 地址 (rsync://[user:pass@]host:873/module/path)", "遠端 Rsync 位址 (rsync://[user:pass@]host:873/module/path)", "Rsync Daemon URL (rsync://[user:pass@]host:873/module/path)", "Rsync URL (rsync://[user:pass@]host:873/module/path)"},
		"rsync.dest_local_lbl":     {"目标本机目录", "目標本機目錄", "Destination Local Directory", "同期先ローカルディレクトリ"},
		"rsync.force_purego":       {"强制使用内置纯 Go Rsync 引擎", "強制使用內建純 Go Rsync 引擎", "Force Built-in Pure-Go Rsync Engine", "内蔵 Pure-Go Rsync エンジンを強制使用"},
		"rsync.purego_auto_note":   {"未检测到本机 rsync 可执行程序：将自动使用内置纯 Go Rsync v27 滚动校验增量引擎（支持 Windows / Linux / macOS 零依赖同步与文件浏览）。", "未偵測到本機 rsync 可執行程式：將自動使用內建純 Go Rsync v27 滾動校驗增量引擎（支援 Windows / Linux / macOS 零相依同步與檔案瀏覽）。", "Host 'rsync' binary not found: automatically using built-in pure-Go Rsync v27 rolling-checksum delta engine (zero external dependencies).", "ローカル rsync 実行ファイル未検出：内蔵 Pure-Go Rsync v27 増分同期エンジンに自動フォールバックします。"},
		"rsync.native_ready_note":  {"已检测到系统 rsync 可执行程序：优先调用原生 rsync，失败或缺失时自动回退至内置纯 Go 引擎。", "已偵測到系統 rsync 可執行程式：優先呼叫原生 rsync，失敗或缺失時自動回退至內建純 Go 引擎。", "System 'rsync' executable detected: prefers native binary with automatic built-in pure-Go fallback.", "システム rsync 検出済み：ネイティブ実行を優先し、不在時は内蔵 Pure-Go へ自動フォールバックします。"},
		"rsync.open_vfs_tab_btn":   {"在文件管理中浏览", "在檔案管理中瀏覽", "Browse in VFS Filer", "ファイル管理で開く"},
		"rsync.srv_title":          {"内置 Rsync 文件服务", "內建 Rsync 檔案服務", "Built-in Rsync Server", "内蔵 Rsync ファイルサーバー"},
		"rsync.srv_start":          {"启动 Rsync 服务", "啟動 Rsync 服務", "Start Rsync Server", "Rsync サーバー起動"},
		"rsync.srv_stop":           {"停止 Rsync 服务", "停止 Rsync 服務", "Stop Rsync Server", "Rsync サーバー停止"},
		"rsync.srv_bind_lbl":       {"监听地址", "監聽位址", "Listen Address", "待受アドレス"},
		"rsync.srv_module_lbl":     {"模块名称", "模組名稱", "Module Name", "モジュール名"},
		"rsync.srv_dir_lbl":        {"共享根目录", "共享根目錄", "Shared Root Directory", "共有ルートフォルダ"},
		"rsync.srv_writable":       {"允许客户端上传 / 创建 / 修改 / 删除", "允許用戶端上傳 / 建立 / 修改 / 刪除", "Allow Client Upload / Write / Delete", "アップロード・変更・削除を許可"},
		"rsync.srv_user_lbl":       {"认证用户名 (留空免密)", "認證使用者名稱 (留空免密)", "Auth Username (optional)", "認証ユーザー名 (任意)"},
		"rsync.srv_pass_lbl":       {"认证密码 (MD4 质询响应)", "認證密碼 (MD4 質詢回應)", "Auth Password (MD4 Challenge)", "認証パスワード"},
		"rsync.srv_prefer_native":  {"优先使用系统 rsync --daemon (不存在时自动回退纯 Go)", "優先使用系統 rsync --daemon (不存在時自動回退純 Go)", "Prefer host 'rsync --daemon' if installed (auto pure-Go fallback)", "システム rsync --daemon を優先 (不在時は Pure-Go)"},
		"rsync.srv_copy_url":       {"复制 rsync:// 链接", "複製 rsync:// 連結", "Copy rsync:// URL", "rsync:// URL をコピー"},
		"rsync.srv_mount_filer":    {"挂载到左侧文件管理", "掛載到左側檔案管理", "Mount in Filer VFS", "ファイラーにマウント"},
		"rsync.srv_running_fmt":    {"运行中 (%s) · 活动连接 %d · ↑ %s · ↓ %s", "執行中 (%s) · 活動連線 %d · ↑ %s · ↓ %s", "Running (%s) · Active %d · TX %s · RX %s", "稼働中 (%s) · 接続 %d · 送信 %s · 受信 %s"},

		// Markdown Notes Studio Overhaul
		"notes.explorer_btn":       {"全部笔记浏览", "全部筆記瀏覽", "All Notes Explorer", "全ノート一覧"},
		"notes.new_general_btn":    {"+ 新建通用笔记", "+ 新建通用筆記", "+ New General Note", "+ 新規汎用ノート"},
		"notes.sec_general":        {"通用独立笔记", "通用獨立筆記", "General Notes", "汎用ノート"},
		"notes.sec_hosts":          {"主机与会话笔记", "主機與會話筆記", "Host & Session Notes", "ホスト・セッションノート"},
		"notes.search_ph":          {"搜索笔记标题或正文…", "搜尋筆記標題或內文…", "Search note titles or content…", "タイトル・本文を検索…"},
		"notes.title_ph":           {"输入独立笔记标题…", "輸入獨立筆記標題…", "Standalone note title…", "ノートタイトルを入力…"},
		"notes.folder_ph":          {"分类目录 (可选)", "分類目錄 (可選)", "Folder (optional)", "フォルダ (任意)"},
		"notes.untitled":           {"未命名通用笔记", "未命名通用筆記", "Untitled General Note", "無題のノート"},
		"notes.delete_btn":         {"删除笔记", "刪除筆記", "Delete Note", "ノート削除"},
		"notes.import_btn":         {"导入 .md", "匯入 .md", "Import .md", ".md インポート"},
		"notes.export_btn":         {"导出 .md", "匯出 .md", "Export .md", ".md エクスポート"},
		"notes.no_notes_match":     {"暂无匹配笔记", "暫無符合筆記", "No matching notes", "一致するノートがありません"},
		"notes.open_link_tip":      {"点击打开或复制链接: %s", "點擊開啟或複製連結: %s", "Click to open or copy link: %s", "クリックしてリンクを開く/コピー: %s"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
