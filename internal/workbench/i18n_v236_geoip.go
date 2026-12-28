// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v236_geoip.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) i18n strings for GeoIP lookup, online Loyalsoldier/geoip
 *        MMDB updates, Settings card, and topology/packet region badges.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"geoip.sec_title":          {"GeoIP 地区识别与离线库", "GeoIP 地區識別與離線庫", "GeoIP Region Lookup & Database", "GeoIP 地域識別・データベース"},
		"geoip.toggle_badges":      {"在拓扑图与检视面板中显示 IP 国家/地区标识", "在拓撲圖與檢視面板中顯示 IP 國家/地區標示", "Show IP country/region badges in topology & inspectors", "トポロジー・インスペクターに IP 国/地域バッジを表示"},
		"geoip.chip_label":         {"地区标识", "地區標示", "GeoIP", "GeoIP"},
		"geoip.chip_tip":           {"显示或隐藏节点上的 IP 国家/地区标识", "顯示或隱藏節點上的 IP 國家/地區標示", "Show or hide IP country/region badges on nodes", "ノード上の IP 国/地域バッジの表示を切り替え"},
		"geoip.field_region":       {"归属地区", "歸屬地區", "Region (GeoIP)", "地域 (GeoIP)"},
		"geoip.source_url_label":   {"MMDB 在线更新源 (默认 Loyalsoldier/geoip)", "MMDB 線上更新來源 (預設 Loyalsoldier/geoip)", "MMDB Update URL (Default: Loyalsoldier/geoip)", "MMDB 更新元 URL (既定: Loyalsoldier/geoip)"},
		"geoip.btn_update":         {"在线更新 GeoIP 库", "線上更新 GeoIP 庫", "Update GeoIP DB", "GeoIP DB を更新"},
		"geoip.btn_updating":       {"更新中...", "更新中...", "Updating...", "更新中..."},
		"geoip.btn_cancel":         {"取消", "取消", "Cancel", "キャンセル"},
		"geoip.btn_reset_url":      {"恢复默认源", "恢復預設來源", "Reset Default", "既定に戻す"},
		"geoip.status_not_loaded":  {"未下载公网库（当前内置 LAN/本机/CGNAT 识别已生效，点击右侧按钮在线下载 Country.mmdb）", "尚未下載公網庫（目前內建 LAN/本機/CGNAT 識別已生效，點擊右側按鈕線上下載 Country.mmdb）", "Public DB not downloaded yet (LAN/Localhost/CGNAT built-in; click Update to fetch Country.mmdb)", "パブリック DB 未取得（LAN/ローカル/CGNAT は内蔵対応済み。右のボタンで Country.mmdb を取得）"},
		"geoip.status_loaded_fmt":  {"已加载 %s · 版本 %s · %s", "已載入 %s · 版本 %s · %s", "Loaded %s · Version %s · %s", "読込済み %s · バージョン %s · %s"},
		"geoip.progress_resolving": {"正在解析 Loyalsoldier/geoip 最新发布版本...", "正在解析 Loyalsoldier/geoip 最新發佈版本...", "Resolving latest Loyalsoldier/geoip release...", "Loyalsoldier/geoip の最新リリースを確認中..."},
		"geoip.progress_dl_fmt":    {"正在下载 Country.mmdb: %s / %s (%.0f%%)", "正在下載 Country.mmdb: %s / %s (%.0f%%)", "Downloading Country.mmdb: %s / %s (%.0f%%)", "Country.mmdb をダウンロード中: %s / %s (%.0f%%)"},
		"geoip.progress_verifying": {"正在校验 SHA-256 与 MMDB 数据库结构...", "正在校驗 SHA-256 與 MMDB 資料庫結構...", "Verifying SHA-256 & MMDB integrity...", "SHA-256 と MMDB 整合性を検証中..."},
		"geoip.update_ok_fmt":      {"GeoIP 库已更新至 %s (%s)", "GeoIP 庫已更新至 %s (%s)", "GeoIP DB updated to %s (%s)", "GeoIP DB を %s に更新しました (%s)"},
		"geoip.update_err_fmt":     {"GeoIP 更新失败: %s", "GeoIP 更新失敗: %s", "GeoIP update failed: %s", "GeoIP 更新に失敗しました: %s"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
