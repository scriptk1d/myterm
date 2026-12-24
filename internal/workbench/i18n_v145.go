/**
 * @file i18n_v145.go
 * @brief Four-locale UI translations (`zh-CN`, `zh-TW`, `en`, `ja`) for `myterm v1.45.0`
 *        covering Quick Commands Root drop zone & inter-folder reordering, universal live file-transfer
 *        progress bars, and persistent hardware-bound MyDesk Device ID & settings.
 * @ingroup workbench
 */
package workbench

func init() {
	registerExtraTranslations(map[string]map[string]string{
		"zh-CN": {
			"snippet.root_drop_bar":       "根目录 / 未分组 (拖入此处移出文件夹)",
			"snippet.root_drop_tip":       "将任意快捷指令拖入此处移回根目录，或将子文件夹拖入此处提升为顶层目录",
			"snippet.move_root_direct":    "移至根目录 (无文件夹)",
			"snippet.folder_move_up":      "上移此文件夹",
			"snippet.folder_move_down":    "下移此文件夹",
			"snippet.folder_promote_root": "提升为顶层文件夹",
			"snippet.folder_reset_order":  "恢复默认目录排序",
			"mydesk.device_id_bound_tip":  "与当前机器硬件 UUID 绑定的固定 9 位设备 ID (重启不改变)",
			"mydesk.reset_hw_id_btn":      "恢复硬件 ID",
			"xfer.global_active_tip":      "点击查看全部文件传输任务与实时进度详情",
		},
		"zh-TW": {
			"snippet.root_drop_bar":       "根目錄 / 未分組 (拖入此處移出資料夾)",
			"snippet.root_drop_tip":       "將任意快捷指令拖入此處移回根目錄，或將子資料夾拖入此處提升為頂層目錄",
			"snippet.move_root_direct":    "移至根目錄 (無資料夾)",
			"snippet.folder_move_up":      "上移此資料夾",
			"snippet.folder_move_down":    "下移此資料夾",
			"snippet.folder_promote_root": "提升為頂層資料夾",
			"snippet.folder_reset_order":  "恢復預設目錄排序",
			"mydesk.device_id_bound_tip":  "與目前機器硬體 UUID 綁定的固定 9 位設備 ID (重啟不改變)",
			"mydesk.reset_hw_id_btn":      "恢復硬體 ID",
			"xfer.global_active_tip":      "點擊查看全部檔案傳輸任務與即時進度詳情",
		},
		"en": {
			"snippet.root_drop_bar":       "Root / Ungrouped (Drop here to move out of folder)",
			"snippet.root_drop_tip":       "Drop any quick command here to move it to root, or drop a subfolder to promote to top level",
			"snippet.move_root_direct":    "Move to Root (Ungrouped)",
			"snippet.folder_move_up":      "Move Folder Up",
			"snippet.folder_move_down":    "Move Folder Down",
			"snippet.folder_promote_root": "Promote Folder to Top Level",
			"snippet.folder_reset_order":  "Reset Folder Sort Order",
			"mydesk.device_id_bound_tip":  "Fixed 9-digit Device ID bound to this machine's hardware UUID across restarts",
			"mydesk.reset_hw_id_btn":      "Hardware ID",
			"xfer.global_active_tip":      "Click to inspect all file transfer tasks and real-time progress",
		},
		"ja": {
			"snippet.root_drop_bar":       "ルート / 未分類 (ここにドロップしてフォルダから移動)",
			"snippet.root_drop_tip":       "クイックコマンドをここにドロップしてルートへ移動、またはサブフォルダを最上位へ昇格",
			"snippet.move_root_direct":    "ルートへ移動 (フォルダなし)",
			"snippet.folder_move_up":      "フォルダを上へ移動",
			"snippet.folder_move_down":    "フォルダを下へ移動",
			"snippet.folder_promote_root": "最上位フォルダへ昇格",
			"snippet.folder_reset_order":  "フォルダ並び順をリセット",
			"mydesk.device_id_bound_tip":  "この端末のハードウェア UUID に紐づく固定 9 桁デバイス ID (再起動後も維持)",
			"mydesk.reset_hw_id_btn":      "固定 ID 復元",
			"xfer.global_active_tip":      "クリックして全ファイル転送タスクと進捗を表示",
		},
	})
}
