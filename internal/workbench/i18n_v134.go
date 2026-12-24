/**
 * @file i18n_v134.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.34.0`:
 *        Next-generation `MyDesk` E2EE Remote Control capabilities including multiplexed VFS file transfer,
 *        multiplexed interactive remote PTY shell & split terminal, live multi-monitor & codec quality switching,
 *        real-time RTT/FPS/bitrate HUD, interactive local connection approval, and active viewer kick/governance.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV134 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV134("en", map[string]string{
		"mydesk.allow_files":         "Allow E2EE File Transfer (VFS)",
		"mydesk.allow_shell":         "Allow E2EE Remote Terminal",
		"mydesk.require_approval":    "Require Local Approval on Connect",
		"mydesk.shared_dir_ph":       "Shared root folder for remote VFS",
		"mydesk.pending_title":       "Incoming Connection Request",
		"mydesk.btn_approve_ctrl":    "Allow Control",
		"mydesk.btn_approve_view":    "View Only",
		"mydesk.btn_reject":          "Reject",
		"mydesk.viewers_title":       "Connected Viewers",
		"mydesk.btn_kick":            "Kick",
		"mydesk.mode_ctrl":           "CTRL",
		"mydesk.mode_view":           "VIEW",
		"mydesk.push_clip_host":      "Broadcast Clipboard",
		"desk.mydesk_files":          "Remote Files",
		"desk.mydesk_upload":         "Upload Files",
		"desk.mydesk_shell":          "Remote Shell",
		"desk.mydesk_split_shell":    "Split Shell",
		"desk.mydesk_exec":           "Quick Exec",
		"desk.mydesk_refresh_frame":  "Keyframe",
		"desk.mydesk_uploaded_msg":   "Uploaded %d item(s) (%s) over MyDesk E2EE VFS",
	})

	mergeV134("zh-CN", map[string]string{
		"mydesk.allow_files":         "允许加密文件传输 (VFS)",
		"mydesk.allow_shell":         "允许加密远程终端 (Shell)",
		"mydesk.require_approval":    "新连接需本机弹窗确认",
		"mydesk.shared_dir_ph":       "远程文件共享根目录 (留空默认主目录)",
		"mydesk.pending_title":       "收到远程控制连接请求",
		"mydesk.btn_approve_ctrl":    "允许控制",
		"mydesk.btn_approve_view":    "仅观看",
		"mydesk.btn_reject":          "拒绝",
		"mydesk.viewers_title":       "在线控制端会话",
		"mydesk.btn_kick":            "断开",
		"mydesk.mode_ctrl":           "控制",
		"mydesk.mode_view":           "观看",
		"mydesk.push_clip_host":      "推送本机剪贴板",
		"desk.mydesk_files":          "远程文件",
		"desk.mydesk_upload":         "上传文件",
		"desk.mydesk_shell":          "远程终端",
		"desk.mydesk_split_shell":    "分屏终端",
		"desk.mydesk_exec":           "快捷命令",
		"desk.mydesk_refresh_frame":  "刷新关键帧",
		"desk.mydesk_uploaded_msg":   "已通过 MyDesk 端到端加密传输 %d 项 (%s) 至远端共享目录",
	})

	mergeV134("zh-TW", map[string]string{
		"mydesk.allow_files":         "允許加密檔案傳輸 (VFS)",
		"mydesk.allow_shell":         "允許加密遠端終端機 (Shell)",
		"mydesk.require_approval":    "新連線需本機確認",
		"mydesk.shared_dir_ph":       "遠端檔案共用根目錄",
		"mydesk.pending_title":       "收到遠端控制連線請求",
		"mydesk.btn_approve_ctrl":    "允許控制",
		"mydesk.btn_approve_view":    "僅觀看",
		"mydesk.btn_reject":          "拒絕",
		"mydesk.viewers_title":       "線上控制端工作階段",
		"mydesk.btn_kick":            "中斷",
		"mydesk.mode_ctrl":           "控制",
		"mydesk.mode_view":           "觀看",
		"mydesk.push_clip_host":      "推送本機剪貼簿",
		"desk.mydesk_files":          "遠端檔案",
		"desk.mydesk_upload":         "上傳檔案",
		"desk.mydesk_shell":          "遠端終端",
		"desk.mydesk_split_shell":    "分割終端",
		"desk.mydesk_exec":           "快捷指令",
		"desk.mydesk_refresh_frame":  "重新整理畫面",
		"desk.mydesk_uploaded_msg":   "已透過 MyDesk 端對端加密傳輸 %d 項 (%s) 至遠端共用目錄",
	})

	mergeV134("ja", map[string]string{
		"mydesk.allow_files":         "暗号化ファイル転送を許可 (VFS)",
		"mydesk.allow_shell":         "暗号化リモート端末を許可 (Shell)",
		"mydesk.require_approval":    "接続時にローカル承認を要求",
		"mydesk.shared_dir_ph":       "リモート共有ルートフォルダ",
		"mydesk.pending_title":       "リモート接続リクエスト",
		"mydesk.btn_approve_ctrl":    "操作を許可",
		"mydesk.btn_approve_view":    "閲覧のみ",
		"mydesk.btn_reject":          "拒否",
		"mydesk.viewers_title":       "接続中のクライアント",
		"mydesk.btn_kick":            "切断",
		"mydesk.mode_ctrl":           "操作",
		"mydesk.mode_view":           "閲覧",
		"mydesk.push_clip_host":      "クリップボード送信",
		"desk.mydesk_files":          "リモートファイル",
		"desk.mydesk_upload":         "ファイル送信",
		"desk.mydesk_shell":          "リモート端末",
		"desk.mydesk_split_shell":    "分割端末",
		"desk.mydesk_exec":           "コマンド実行",
		"desk.mydesk_refresh_frame":  "キーフレーム更新",
		"desk.mydesk_uploaded_msg":   "MyDesk E2EE 経由で %d 件 (%s) をアップロードしました",
	})
}
