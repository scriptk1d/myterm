// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

package workbench

func init() {
	rows := map[string][4]string{
		"pve.menu_studio":      {"PVE 集群管理器 (Proxmox VE)…", "PVE 叢集管理器 (Proxmox VE)…", "PVE Cluster Manager (Proxmox VE)…", "PVE クラスター管理 (Proxmox VE)…"},
		"pve.studio_tab_title": {"PVE 集群", "PVE 叢集", "PVE Studio", "PVE スタジオ"},
		"pve.welcome_pill":     {"PVE 集群", "PVE 叢集", "PVE Studio", "PVE 管理"},
		"pve.toolkit_title":    {"PVE 集群管理面板", "PVE 叢集管理面板", "PVE Cluster Studio", "PVE クラスター管理"},
		"pve.save_bookmark":    {"保存书签", "儲存書籤", "Save Bookmark", "ブックマーク保存"},
		"pve.bookmark_saved":   {"已保存 PVE 书签", "已儲存 PVE 書籤", "Saved PVE bookmark", "PVE ブックマークを保存しました"},
		"pve.open_detected_tip":{"检测到远程主机为 Proxmox VE，点击直接通过当前 SSH 免密管理", "偵測到遠端主機為 Proxmox VE，點擊直接透過目前 SSH 免密管理", "Proxmox VE detected on this SSH host; click to open PVE Studio via SSH", "Proxmox VE を検出しました。クリックして SSH 経由で開く"},
		"pve.connect":          {"连接", "連線", "Connect", "接続"},
		"pve.disconnect":       {"断开", "中斷", "Disconnect", "切断"},
		"pve.refresh":          {"刷新", "重新整理", "Refresh", "更新"},
		"pve.conn_settings":    {"连接设置", "連線設定", "Connection", "接続設定"},
		"pve.mode_https":       {"直连 HTTPS API", "直連 HTTPS API", "Direct HTTPS API", "直接 HTTPS API"},
		"pve.mode_ssh_tunnel":  {"SSH 隧道 (8006)", "SSH 通道 (8006)", "SSH Tunnel (8006)", "SSH トンネル (8006)"},
		"pve.mode_ssh_pvesh":   {"SSH 免密 (pvesh)", "SSH 免密 (pvesh)", "SSH CLI (pvesh)", "SSH 経由 (pvesh)"},
		"pve.auth_token":       {"API Token", "API Token", "API Token", "API トークン"},
		"pve.auth_password":    {"账号密码", "帳號密碼", "Password", "パスワード"},
		"pve.host":             {"主机 / IP", "主機 / IP", "Host / IP", "ホスト / IP"},
		"pve.port":             {"端口", "連接埠", "Port", "ポート"},
		"pve.token_id":         {"Token ID (如 root@pam!myterm)", "Token ID (如 root@pam!myterm)", "Token ID (e.g. root@pam!myterm)", "Token ID (例: root@pam!myterm)"},
		"pve.token_secret":     {"Token Secret", "Token Secret", "Token Secret", "Token Secret"},
		"pve.username":         {"用户名 (如 root@pam)", "使用者名稱 (如 root@pam)", "Username (e.g. root@pam)", "ユーザー名 (例: root@pam)"},
		"pve.password":         {"密码", "密碼", "Password", "パスワード"},
		"pve.insecure_tls":     {"跳过自签证书校验", "略過自簽憑證校驗", "Skip TLS Verify", "TLS 検証をスキップ"},
		"pve.search_ph":        {"筛选节点 / VM / LXC…", "篩選節點 / VM / LXC…", "Filter nodes / VMs / LXCs…", "ノード / VM / LXC を検索…"},
		"pve.sec_nodes":        {"节点 (Nodes)", "節點 (Nodes)", "Nodes", "ノード"},
		"pve.sec_guests":       {"虚拟机与容器 (QEMU / LXC)", "虛擬機與容器 (QEMU / LXC)", "Virtual Machines & Containers", "仮想マシン・コンテナ"},
		"pve.sec_storage":      {"存储 (Storage)", "儲存 (Storage)", "Storage", "ストレージ"},
		"pve.tab_overview":     {"概览", "概覽", "Overview", "概要"},
		"pve.tab_snapshots":    {"快照", "快照", "Snapshots", "スナップショット"},
		"pve.tab_storage":      {"存储内容", "儲存內容", "Storage", "ストレージ"},
		"pve.tab_tasks":        {"任务记录", "工作紀錄", "Tasks", "タスク"},
		"pve.act_start":        {"启动", "啟動", "Start", "起動"},
		"pve.act_shutdown":     {"安全关机", "安全關機", "Shutdown", "シャットダウン"},
		"pve.act_reboot":       {"重启", "重啟", "Reboot", "再起動"},
		"pve.act_stop":         {"强制停止", "強制停止", "Stop", "強制停止"},
		"pve.act_vnc":          {"VNC 控制台", "VNC 主控台", "VNC Console", "VNC コンソール"},
		"pve.act_shell":        {"终端 Shell", "終端機 Shell", "Shell", "シェル"},
		"pve.snap_name_ph":     {"快照名称 (如 pre-upgrade)", "快照名稱 (如 pre-upgrade)", "Snapshot name (e.g. pre-upgrade)", "スナップショット名"},
		"pve.snap_desc_ph":     {"备注说明 (可选)", "備註說明 (選填)", "Description (optional)", "説明 (任意)"},
		"pve.snap_create":      {"创建快照", "建立快照", "Create Snapshot", "作成"},
		"pve.snap_rollback":    {"回滚", "復原", "Rollback", "ロールバック"},
		"pve.snap_delete":      {"删除", "刪除", "Delete", "削除"},
		"pve.trust_fp_btn":     {"信任并固定指纹", "信任並固定指紋", "Trust & Pin Fingerprint", "フィンガープリントを信頼"},
		"pve.sudo_prompt":      {"当前 SSH 用户无 pvesh 管理权限，请输入 sudo 密码提权：", "目前 SSH 使用者無 pvesh 管理權限，請輸入 sudo 密碼提權：", "SSH user lacks pvesh privileges. Enter sudo password to elevate:", "SSH ユーザーに pvesh 権限がありません。sudo パスワードを入力してください:"},
		"pve.sudo_apply":       {"提权重试", "提權重試", "Elevate & Retry", "権限昇格して再試行"},
		"pve.empty_hint":       {"填写 Proxmox VE 地址与凭据并点击连接，或在已打开的 SSH 会话中直接进入。", "填寫 Proxmox VE 位址與憑證並點擊連線，或在已開啟的 SSH 工作階段中直接進入。", "Enter Proxmox VE host and credentials to connect, or open directly from an active SSH session.", "Proxmox VE のホストと認証情報を入力して接続するか、SSH セッションから直接開いてください。"},
	}

	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
