// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v242_toast_sudo.go
 * @brief Four-locale (en, zh-CN, zh-TW, ja) localization keys for 3-tier privilege escalation modal and toast notifications.
 * @ingroup workbench
 */
package workbench

func init() {
	merge := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	merge("en", map[string]string{
		"sudo.mode_sudo":       "sudo Password",
		"sudo.mode_su":         "Root / Account (su)",
		"sudo.root_user_lbl":   "Privileged Account",
		"sudo.root_user_ph":    "root",
		"sudo.no_sudoers_hint": "Current user does not have sudo permission. Switched to root/su authentication.",
		"sudo.btn_open_modal":  "Authenticate",
		"sudo.su_pass_lbl":     "Account Password",
		"sudo.su_pass_ph":      "Enter root / privileged account password…",
	})

	merge("zh-CN", map[string]string{
		"sudo.mode_sudo":       "sudo 密码提权",
		"sudo.mode_su":         "root / 特权账号 (su)",
		"sudo.root_user_lbl":   "特权账号",
		"sudo.root_user_ph":    "root",
		"sudo.no_sudoers_hint": "当前用户无 sudo 权限，已自动切换为 root / su 账号密码认证。",
		"sudo.btn_open_modal":  "提权认证",
		"sudo.su_pass_lbl":     "特权账号密码",
		"sudo.su_pass_ph":      "请输入 root 或特权账号密码…",
	})

	merge("zh-TW", map[string]string{
		"sudo.mode_sudo":       "sudo 密碼提權",
		"sudo.mode_su":         "root / 特權帳號 (su)",
		"sudo.root_user_lbl":   "特權帳號",
		"sudo.root_user_ph":    "root",
		"sudo.no_sudoers_hint": "目前使用者無 sudo 權限，已自動切換為 root / su 帳號密碼驗證。",
		"sudo.btn_open_modal":  "提權驗證",
		"sudo.su_pass_lbl":     "特權帳號密碼",
		"sudo.su_pass_ph":      "請輸入 root 或特權帳號密碼…",
	})

	merge("ja", map[string]string{
		"sudo.mode_sudo":       "sudo パスワード昇格",
		"sudo.mode_su":         "root / 特権アカウント (su)",
		"sudo.root_user_lbl":   "特権アカウント",
		"sudo.root_user_ph":    "root",
		"sudo.no_sudoers_hint": "現在のユーザーには sudo 権限がありません。root / su 認証に切り替えました。",
		"sudo.btn_open_modal":  "権限昇格",
		"sudo.su_pass_lbl":     "アカウントパスワード",
		"sudo.su_pass_ph":      "root または特権アカウントのパスワードを入力…",
	})
}
