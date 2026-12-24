/**
 * @file i18n_v132.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.32.0`:
 *        IDE / File-Explorer Grade JSON Folder-Tree UX (breadcrumbs, depth controls, subtree JSON copy,
 *        detail preview bar, keyboard hints, concise refresh actions) and zero-overflow Ops/Tunnels sidebar polish.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV132 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV132("en", map[string]string{
		"insp.mode_tree":         "JSON Folder Tree",
		"insp.refresh_btn":       "Refresh",
		"insp.depth_1":           "L1",
		"insp.depth_2":           "L2",
		"insp.copy_subtree_json": "Copy Folder JSON",
		"insp.breadcrumb_root":   "root",
		"insp.nodes_stat":        "%d / %d nodes",
		"insp.matches_stat":      "%d matches",
		"insp.detail_folder_tip": "Folder containing %s — press → to expand, ← to collapse, or Copy Folder JSON.",
		"insp.key_nav_hint":      "↑↓ Select · ←→ Fold/Expand · Enter Toggle",
		"ops.sock_auto_ph":       "Unix socket path (leave blank to auto-detect)",
		"tunnels.grid_all":       "All",
		"tunnels.grid_relay":     "Port & Chains",
	})

	mergeV132("zh-CN", map[string]string{
		"insp.mode_tree":         "JSON 目录树",
		"insp.refresh_btn":       "刷新",
		"insp.depth_1":           "1 层",
		"insp.depth_2":           "2 层",
		"insp.copy_subtree_json": "复制目录 JSON",
		"insp.breadcrumb_root":   "根目录",
		"insp.nodes_stat":        "显示 %d / 共 %d 项",
		"insp.matches_stat":      "匹配 %d 项",
		"insp.detail_folder_tip": "目录共包含 %s — 支持方向键 ←/→ 折叠展开，或一键复制当前目录 JSON。",
		"insp.key_nav_hint":      "↑↓ 移动 · ←→ 折叠/展开 · 回车切换",
		"ops.sock_auto_ph":       "自定义 Unix 套接字路径 (留空自动探测)",
		"tunnels.grid_all":       "全部服务",
		"tunnels.grid_relay":     "端口与链转发",
	})

	mergeV132("zh-TW", map[string]string{
		"insp.mode_tree":         "JSON 目錄樹",
		"insp.refresh_btn":       "重新整理",
		"insp.depth_1":           "1 層",
		"insp.depth_2":           "2 層",
		"insp.copy_subtree_json": "複製目錄 JSON",
		"insp.breadcrumb_root":   "根目錄",
		"insp.nodes_stat":        "顯示 %d / 共 %d 項",
		"insp.matches_stat":      "符合 %d 項",
		"insp.detail_folder_tip": "目錄共包含 %s — 支援方向鍵 ←/→ 折疊展開，或一鍵複製目前目錄 JSON。",
		"insp.key_nav_hint":      "↑↓ 移動 · ←→ 折疊/展開 · Enter 切換",
		"ops.sock_auto_ph":       "自訂 Unix Socket 路徑 (留空自動偵測)",
		"tunnels.grid_all":       "全部服務",
		"tunnels.grid_relay":     "連接埠與鏈轉發",
	})

	mergeV132("ja", map[string]string{
		"insp.mode_tree":         "JSON フォルダツリー",
		"insp.refresh_btn":       "更新",
		"insp.depth_1":           "1階層",
		"insp.depth_2":           "2階層",
		"insp.copy_subtree_json": "フォルダ JSON をコピー",
		"insp.breadcrumb_root":   "ルート",
		"insp.nodes_stat":        "%d / %d 項目",
		"insp.matches_stat":      "%d 件一致",
		"insp.detail_folder_tip": "フォルダ内 %s — ←/→ キーで開閉、またはフォルダ JSON をコピーできます。",
		"insp.key_nav_hint":      "↑↓ 選択 · ←→ 開閉 · Enter 切替",
		"ops.sock_auto_ph":       "Unix ソケットパス (空欄で自動検出)",
		"tunnels.grid_all":       "すべて",
		"tunnels.grid_relay":     "ポート・多段転送",
	})
}
