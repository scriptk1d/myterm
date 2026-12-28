/**
 * @file i18n_v200.go
 * @brief Four-locale (`en`, `zh-CN`, `zh-TW`, `ja`) UI translations for `myterm v2.1.0` Official Release:
 *        Unified Relay selector for Public TCP/UDP Port Penetration, localized SOCKS5/S3 options, and MyDesk polish.
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV200 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV200("zh-CN", map[string]string{
		"common.edit":           "编辑",
		"common.delete":         "删除",
		"ptun.relay_select_lbl": "中继服务器",
		"ptun.local_hub_opt":    "本地自建中继",
		"ptun.no_relay_hint":    "尚未添加中继服务器，请先在「中继管理」中添加。",
		"conn.socks5_addr":      "SOCKS5 代理地址",
		"conn.socks5_user":      "用户名（可选）",
		"conn.socks5_pass":      "密码（可选）",
		"conn.serial_need_host": "请填写远程串口连接的 SSH 主机地址",
		"s3mgr.opt_https":       "HTTPS 加密",
		"s3mgr.opt_path_style":  "路径风格",
	})

	mergeV200("zh-TW", map[string]string{
		"common.edit":           "編輯",
		"common.delete":         "刪除",
		"ptun.relay_select_lbl": "中繼伺服器",
		"ptun.local_hub_opt":    "本機自建中繼",
		"ptun.no_relay_hint":    "尚未新增中繼伺服器，請先在「中繼管理」中新增。",
		"conn.socks5_addr":      "SOCKS5 代理位址",
		"conn.socks5_user":      "使用者名稱（可選）",
		"conn.socks5_pass":      "密碼（可選）",
		"conn.serial_need_host": "請填寫遠端序列埠連線的 SSH 主機位址",
		"s3mgr.opt_https":       "HTTPS 加密",
		"s3mgr.opt_path_style":  "路徑風格",
	})

	mergeV200("en", map[string]string{
		"common.edit":           "Edit",
		"common.delete":         "Delete",
		"ptun.relay_select_lbl": "Relay Server",
		"ptun.local_hub_opt":    "Local Self-Hosted Relay",
		"ptun.no_relay_hint":    "No relay servers added yet. Add one in Relay Manager first.",
		"conn.socks5_addr":      "SOCKS5 Proxy Address",
		"conn.socks5_user":      "Username (Optional)",
		"conn.socks5_pass":      "Password (Optional)",
		"conn.serial_need_host": "Please specify a remote SSH host for remote serial port connection",
		"s3mgr.opt_https":       "HTTPS",
		"s3mgr.opt_path_style":  "Path-Style",
	})

	mergeV200("ja", map[string]string{
		"common.edit":           "編集",
		"common.delete":         "削除",
		"ptun.relay_select_lbl": "リレーサーバー",
		"ptun.local_hub_opt":    "ローカル自前リレー",
		"ptun.no_relay_hint":    "リレーサーバーが未登録です。「リレー管理」から追加してください。",
		"conn.socks5_addr":      "SOCKS5 プロキシアドレス",
		"conn.socks5_user":      "ユーザー名（任意）",
		"conn.socks5_pass":      "パスワード（任意）",
		"conn.serial_need_host": "リモートシリアル接続先の SSH ホストを入力してください",
		"s3mgr.opt_https":       "HTTPS",
		"s3mgr.opt_path_style":  "パススタイル",
	})
}
