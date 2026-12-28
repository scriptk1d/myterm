/**
 * @file i18n_v152.go
 * @brief Four-locale UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.52.0`:
 *        per-folder optional protocol category grouping, file-manager folder drill-down breadcrumbs,
 *        and dashed tree connector guide rails.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV152 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV152("en", map[string]string{
		"tree.root_crumb":            "Root",
		"tree.up_btn":                "Up",
		"tree.up_tip":                "Return to parent directory",
		"tree.enter_btn":             "Enter",
		"tree.enter_tip":             "Open folder exclusively (double-click row or click Enter)",
		"tree.enter_menu":            "Open Folder View (Show Contents Only)",
		"tree.exit_focus_menu":       "Exit Folder View (Back to Full Tree)",
		"tree.empty_folder":          "This folder is currently empty.",
		"folder.proto_section_label": "Protocol Sub-Categories Inside Folder",
		"folder.proto_mode_grouped":  "Group by Protocol Categories",
		"folder.proto_mode_flat":     "No Protocol Categories (Flat List)",
		"folder.proto_pick_hint":     "Select which protocol branches to display under this folder (select all for automatic classification):",
		"folder.proto_auto_all":      "Auto (All Present Protocols)",
		"folder.proto_toggle_menu":   "Group Items by Protocol Category",
		"folder.proto_root_menu":     "Group Root Ungrouped Items by Protocol",
		"folder.proto_cfg_menu":      "Folder Settings & Protocol Categories...",
		"folder.new_conn_in_cat":     "New Connection in This Category...",
	})

	mergeV152("zh-CN", map[string]string{
		"tree.root_crumb":            "根目录",
		"tree.up_btn":                "上一级",
		"tree.up_tip":                "返回上一级目录",
		"tree.enter_btn":             "进入",
		"tree.enter_tip":             "进入此文件夹仅展示内部条目（也可双击文件夹行）",
		"tree.enter_menu":            "进入此文件夹（仅展示该目录内容）",
		"tree.exit_focus_menu":       "返回完整树形目录（根目录）",
		"tree.empty_folder":          "当前目录暂无条目",
		"folder.proto_section_label": "文件夹内协议分类展示方式",
		"folder.proto_mode_grouped":  "按协议分类展示",
		"folder.proto_mode_flat":     "无协议分类（直接平铺）",
		"folder.proto_pick_hint":     "勾选此文件夹下要展示的协议分类（全选则按文件夹内已有会话协议自动归类）：",
		"folder.proto_auto_all":      "自动匹配全部协议",
		"folder.proto_toggle_menu":   "在此文件夹下按协议分类展示",
		"folder.proto_root_menu":     "根目录未分组会话按协议分类展示",
		"folder.proto_cfg_menu":      "文件夹与协议分类设置…",
		"folder.new_conn_in_cat":     "在此协议分类新建连接…",
	})

	mergeV152("zh-TW", map[string]string{
		"tree.root_crumb":            "根目錄",
		"tree.up_btn":                "上一層",
		"tree.up_tip":                "返回上一層目錄",
		"tree.enter_btn":             "進入",
		"tree.enter_tip":             "進入此資料夾僅顯示內部項目（亦可雙擊資料夾列）",
		"tree.enter_menu":            "進入此資料夾（僅顯示該目錄內容）",
		"tree.exit_focus_menu":       "返回完整樹狀目錄（根目錄）",
		"tree.empty_folder":          "目前目錄尚無項目",
		"folder.proto_section_label": "資料夾內協定分類顯示方式",
		"folder.proto_mode_grouped":  "依協定分類顯示",
		"folder.proto_mode_flat":     "無協定分類（直接平鋪）",
		"folder.proto_pick_hint":     "勾選此資料夾下要顯示的協定分類（全選則依資料夾內現有連線協定自動歸類）：",
		"folder.proto_auto_all":      "自動符合全部協定",
		"folder.proto_toggle_menu":   "在此資料夾下依協定分類顯示",
		"folder.proto_root_menu":     "根目錄未分組連線依協定分類顯示",
		"folder.proto_cfg_menu":      "資料夾與協定分類設定…",
		"folder.new_conn_in_cat":     "在此協定分類新增連線…",
	})

	mergeV152("ja", map[string]string{
		"tree.root_crumb":            "ルート",
		"tree.up_btn":                "上へ",
		"tree.up_tip":                "親フォルダへ戻る",
		"tree.enter_btn":             "開く",
		"tree.enter_tip":             "このフォルダ内のみを表示（ダブルクリックでも移動可能）",
		"tree.enter_menu":            "このフォルダを開く（中身のみ表示）",
		"tree.exit_focus_menu":       "全体ツリー表示へ戻る（ルート）",
		"tree.empty_folder":          "このフォルダは空です",
		"folder.proto_section_label": "フォルダ内のプロトコル分類表示",
		"folder.proto_mode_grouped":  "プロトコル別に分類表示",
		"folder.proto_mode_flat":     "分類なし（フラット表示）",
		"folder.proto_pick_hint":     "このフォルダ配下に表示するプロトコル分類を選択（全選択時は存在するプロトコルを自動表示）：",
		"folder.proto_auto_all":      "自動（全プロトコル）",
		"folder.proto_toggle_menu":   "フォルダ内をプロトコル別に分類表示",
		"folder.proto_root_menu":     "ルートの未分類接続をプロトコル別に表示",
		"folder.proto_cfg_menu":      "フォルダとプロトコル分類の設定…",
		"folder.new_conn_in_cat":     "このプロトコル分類に新規接続を作成…",
	})
}
