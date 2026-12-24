/**
 * @file i18n_v138.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.38.0`:
 *        ISO 9241-115:2024 ergonomic progressive disclosure, smart connection omnibox, input clear affordances,
 *        and overflow-proof status bar tools menu.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV138 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV138("en", map[string]string{
		"ui.more_info":               "Details & Usage Notes",
		"ui.clear_input":             "Clear (Esc)",
		"conn.smart_paste_ph":        "Quick parse: ssh -p 2222 user@host -i ~/.ssh/id_ed25519  or  rdp://user@host:3389",
		"conn.smart_apply_btn":       "Parse",
		"conn.smart_parsed_msg":      "Parsed endpoint parameters",
		"explorer.search_connect_ph": "Filter sessions or type user@host:port (Enter to connect)...",
		"explorer.quick_connect_btn": "Connect",
		"status.tools_overflow":      "Tools",
	})

	mergeV138("zh-CN", map[string]string{
		"ui.more_info":               "功能说明与提示",
		"ui.clear_input":             "清空输入 (Esc)",
		"conn.smart_paste_ph":        "快速解析：粘贴 ssh -p 2222 user@host -i 密钥 或 rdp://user@host:3389 回车即填",
		"conn.smart_apply_btn":       "解析填充",
		"conn.smart_parsed_msg":      "已自动解析并填充连接参数",
		"explorer.search_connect_ph": "筛选会话，或输入 user@host:port 回车直连...",
		"explorer.quick_connect_btn": "直连",
		"status.tools_overflow":      "会话工具",
	})

	mergeV138("zh-TW", map[string]string{
		"ui.more_info":               "功能說明與提示",
		"ui.clear_input":             "清除輸入 (Esc)",
		"conn.smart_paste_ph":        "快速解析：貼上 ssh -p 2222 user@host -i 金鑰 或 rdp://user@host:3389 按 Enter 自動填入",
		"conn.smart_apply_btn":       "解析填入",
		"conn.smart_parsed_msg":      "已自動解析並填入連線參數",
		"explorer.search_connect_ph": "篩選工作階段，或輸入 user@host:port 按 Enter 直連...",
		"explorer.quick_connect_btn": "直連",
		"status.tools_overflow":      "工具",
	})

	mergeV138("ja", map[string]string{
		"ui.more_info":               "詳細とヒント",
		"ui.clear_input":             "クリア (Esc)",
		"conn.smart_paste_ph":        "クイック解析: ssh -p 2222 user@host -i 鍵 または rdp://user@host:3389 を貼付",
		"conn.smart_apply_btn":       "解析",
		"conn.smart_parsed_msg":      "接続パラメータを自動入力しました",
		"explorer.search_connect_ph": "検索、または user@host:port で Enter 直結...",
		"explorer.quick_connect_btn": "接続",
		"status.tools_overflow":      "ツール",
	})
}
