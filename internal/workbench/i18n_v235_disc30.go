// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v235_disc30.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog additions for Discussion #30
 *        GUI ergonomics, label accuracy, and design-system unification.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		// Generic refresh label (replaces misborrowed host.refresh outside Host Info)
		"ui.refresh":               {"刷新", "重新整理", "Refresh", "更新"},
		"ui.browse_btn":            {"浏览...", "瀏覽...", "Browse...", "参照..."},

		// Localized built-in Auto-Responder (Expect) seed rules
		"expect.seed.uboot":        {"U-Boot 倒计时中断引导", "U-Boot 倒數中斷引導", "U-Boot Autoboot Countdown Interrupt", "U-Boot 自動起動カウントダウン中断"},
		"expect.seed.switch_more":  {"网络交换机/路由器 --More-- 自动翻页", "網路交換器/路由器 --More-- 自動翻頁", "Switch / Router --More-- Auto-Page", "スイッチ/ルータ --More-- 自動ページ送り"},
		"expect.seed.continue_yes": {"交互式 Continue (yes/no) 自动确认", "互動式 Continue (yes/no) 自動確認", "Interactive Continue (yes/no) Auto-Confirm", "対話型 Continue (yes/no) 自動確認"},

		// Directory Sync human-readable mode labels & empty states
		"sync.mode_bidir_newer":    {"双向同步 (保留较新文件)", "雙向同步 (保留較新檔案)", "Bidirectional (Keep Newer)", "双方向同期 (新しい方を優先)"},
		"sync.mode_local_to_rem":   {"仅推送 (本地 -> 远端)", "僅推送 (本機 -> 遠端)", "Push Only (Local to Remote)", "プッシュのみ (ローカル -> リモート)"},
		"sync.mode_rem_to_local":   {"仅拉取 (远端 -> 本地)", "僅拉取 (遠端 -> 本機)", "Pull Only (Remote to Local)", "プルのみ (リモート -> ローカル)"},
		"sync.empty_hint":          {"点击扫描对比目录差异", "點擊掃描對比目錄差異", "Run a comparison to inspect directory differences.", "比較を実行してディレクトリの差分を表示します。"},
		"search.empty_hint":        {"输入文件名通配符或关键字并开始搜索", "輸入檔名萬用字元或關鍵字並開始搜尋", "Enter a filename pattern or keyword and run search.", "ファイル名パターンまたはキーワードを入力して検索します。"},

		// Unlabeled numeric dropdown labels
		"batch.workers_lbl":        {"并发", "併發", "Workers", "並列"},
		"batch.timeout_lbl":        {"超时(秒)", "逾時(秒)", "Timeout (s)", "タイムアウト(秒)"},
		"batch.empty_output":       {"运行批量任务后，各节点输出将实时显示在此处。", "執行批次任務後，各節點輸出將即時顯示在此處。", "Select targets and run a command to view live node output here.", "ターゲットを選択して実行すると、各ノードの出力がここに表示されます。"},
		"pathdiag.probes_lbl":      {"探测次数", "探測次數", "Probes", "回数"},

		// Crontab 5th field (Month)
		"cron.month_lbl":           {"月 (1-12)", "月 (1-12)", "Month", "月"},

		// Concise KVM Studio detail tab labels (prevent truncation at 1440x900)
		"kvm.tab_overview_short":   {"概览", "概覽", "Overview", "概要"},
		"kvm.tab_cpu_short":        {"CPU/内存", "CPU/記憶體", "CPU", "CPU"},
		"kvm.tab_disks_short":      {"磁盘", "磁碟", "Disks", "ディスク"},
		"kvm.tab_nics_short":       {"网卡", "網卡", "NICs", "NIC"},
		"kvm.tab_display_short":    {"显示", "顯示", "Display", "表示"},
		"kvm.tab_snaps_short":      {"快照", "快照", "Snapshots", "スナップ"},
		"kvm.tab_xml_short":        {"XML", "XML", "XML", "XML"},

		// Empty states
		"wg.empty_peers_title":     {"暂无 WireGuard 客户端节点", "暫無 WireGuard 用戶端節點", "No WireGuard Peers Configured", "WireGuard ピアがありません"},
		"wg.empty_peers_hint":      {"点击上方「快速添加租户」或输入节点名称创建新的对端配置。", "點擊上方「快速新增租戶」或輸入節點名稱建立新的對端設定。", "Click Quick Add Tenant or enter a peer name above to provision a client.", "上のクイック追加または名前入力から新しいクライアントを作成してください。"},
		"upd.picker_empty_title":   {"暂无可用安装包列表", "暫無可用安裝套件清單", "No Release Packages Loaded", "パッケージ一覧がありません"},
		"upd.picker_empty_hint":    {"请先检查更新或等待发布资产清单加载完成。", "請先檢查更新或等待發佈資產清單載入完成。", "Check for updates first or wait for release assets to finish loading.", "先に更新を確認するか、リリース資産の読み込みを待ってください。"},
		"upd.picker_arch_unknown":  {"目标架构信息待检测。", "目標架構資訊待偵測。", "Target OS & CPU architecture pending detection.", "対象 OS と CPU アーキテクチャを検出中です。"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
