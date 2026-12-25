// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v234_w2.go
 * @brief Standalone four-locale (zh-CN, zh-TW, en, ja) localization keys for Phase 87 Worker 2
 *        (Toolkit Rsync Daemon NIC/IP/port selector, open-toolkit shortcut, and cancellable scan buttons).
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"rsync.open_toolkit_server": {"打开工具集 Rsync 服务端", "開啟工具集 Rsync 伺服器", "Open Toolkit Rsync Server", "ツールキット Rsync サーバーを開く"},
		"rsync.srv_nic_lbl":         {"监听网卡 / 地址", "監聽網卡 / 位址", "Listen Interface / IP", "待受インターフェース / IP"},
		"rsync.srv_nic_all":         {"0.0.0.0 (监听全部网卡)", "0.0.0.0 (監聽全部網卡)", "0.0.0.0 (All Interfaces)", "0.0.0.0 (全インターフェース)"},
		"rsync.srv_nic_loopback":    {"127.0.0.1 (仅本机回环)", "127.0.0.1 (僅本機迴環)", "127.0.0.1 (Loopback Only)", "127.0.0.1 (ループバックのみ)"},
		"rsync.srv_nic_custom":      {"自定义监听 IP…", "自訂監聽 IP…", "Custom Listen IP...", "カスタム待受 IP…"},
		"rsync.srv_custom_ip_lbl":   {"自定义 IP", "自訂 IP", "Custom IP", "カスタム IP"},
		"rsync.srv_port_lbl":        {"端口", "連接埠", "Port", "ポート"},
		"rsync.srv_refresh_nics":    {"刷新网卡", "重新整理網卡", "Refresh NICs", "NIC 更新"},
		"rsync.srv_hot_rebind_note": {"修改网卡、IP 或端口后将自动热重载监听", "修改網卡、IP 或連接埠後將自動熱重載監聽", "Changes to interface, IP, or port hot-rebind automatically", "NIC/IP/ポート変更時は自動的に再バインドします"},
		"common.stop_interrupt":     {"停止 / 中断", "停止 / 中斷", "Stop / Cancel", "停止 / 中断"},
		"mydesk.lan_scan_stop":      {"停止扫描", "停止掃描", "Stop Scan", "スキャン停止"},
		"s3.cancel_op":              {"停止 / 中断", "停止 / 中斷", "Stop / Cancel", "停止 / 中断"},
		"s3.op_cancelled":           {"操作已取消", "操作已取消", "Operation cancelled", "操作をキャンセルしました"},
		"filer.sync_stop":           {"停止 / 中断", "停止 / 中斷", "Stop / Cancel", "停止 / 中断"},
		"filer.search_stop":         {"停止 / 中断", "停止 / 中斷", "Stop / Cancel", "停止 / 中断"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
