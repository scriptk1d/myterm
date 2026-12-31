// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v240_kvm.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization catalog for pure-Go KVM / Libvirt virtualization management,
 *        New Connection live VM picker, embedded VNC / VIR_NET_STREAM serial console / Guest SSH jump,
 *        SPICE dual-mode compatibility, hardware editor, live ISO hot-mount, snapshots, and Quick-Create VM Wizard.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		// Driver & Menu entries
		"kvm.driver_label":       {"libvirt (KVM / QEMU 虚拟机直连与管控)", "libvirt (KVM / QEMU 虛擬機直連與管控)", "libvirt (KVM / QEMU VM Direct & Studio)", "libvirt (KVM / QEMU 仮想マシン直結・管理)"},
		"kvm.menu_studio":        {"KVM 虚拟化管理器 (Libvirt)…", "KVM 虛擬化管理器 (Libvirt)…", "KVM Virtualization Manager (Libvirt)…", "KVM 仮想化マネージャー (Libvirt)…"},
		"kvm.studio_tab_title":   {"KVM 虚拟化", "KVM 虛擬化", "KVM Studio", "KVM 仮想化"},
		"kvm.open_studio_btn":    {"KVM 虚拟化工作台", "KVM 虛擬化工作台", "KVM Studio", "KVM ワークベンチ"},
		"kvm.badge":              {"KVM", "KVM", "KVM", "KVM"},

		// New Connection KVM Live Picker
		"kvm.conn_host_source":   {"宿主机连接方式", "宿主機連線方式", "Hypervisor Connection", "ハイパーバイザ接続方式"},
		"kvm.host_local_sys":     {"本机 Libvirt (qemu:///system)", "本機 Libvirt (qemu:///system)", "Local Libvirt (qemu:///system)", "ローカル Libvirt (qemu:///system)"},
		"kvm.host_local_sess":    {"本机用户态 (qemu:///session)", "本機使用者態 (qemu:///session)", "Local Session (qemu:///session)", "ローカルセッション (qemu:///session)"},
		"kvm.host_saved_ssh":     {"复用已存 SSH 宿主机书签", "複用已存 SSH 宿主機書籤", "Saved SSH Host Bookmark", "保存済み SSH ホストブックマーク"},
		"kvm.host_custom_ssh":    {"自定义远程 SSH 宿主机", "自訂遠端 SSH 宿主機", "Custom Remote SSH Host", "カスタムリモート SSH ホスト"},
		"kvm.saved_ssh_pick":     {"选择 SSH 宿主机书签", "選擇 SSH 宿主機書籤", "Select SSH Bookmark", "SSH ブックマークを選択"},
		"kvm.no_ssh_bookmarks":   {"暂无已保存的 SSH 书签，请切换到自定义远程 SSH", "暫無已儲存的 SSH 書籤，請切換到自訂遠端 SSH", "No saved SSH bookmarks; use Custom Remote SSH", "保存済み SSH がありません。カスタム SSH を使用してください"},
		"kvm.ssh_host_lbl":       {"宿主机 IP / 域名", "宿主機 IP / 網域", "SSH Host / IP", "SSH ホスト / IP"},
		"kvm.ssh_port_lbl":       {"SSH 端口", "SSH 連接埠", "SSH Port", "SSH ポート"},
		"kvm.ssh_user_lbl":       {"SSH 用户名", "SSH 使用者名稱", "SSH Username", "SSH ユーザー名"},
		"kvm.ssh_pass_lbl":       {"SSH 密码 (或留空用密钥/密钥环)", "SSH 密碼 (或留空用金鑰/金鑰環)", "SSH Password (or Key/Keyring)", "SSH パスワード (または鍵/キーリング)"},
		"kvm.fetch_vms_btn":      {"探测虚拟机列表", "探測虛擬機清單", "Fetch VM List", "VM 一覧を取得"},
		"kvm.fetching_vms":       {"正在通过 Libvirt RPC 枚举虚拟机…", "正在透過 Libvirt RPC 列舉虛擬機…", "Querying VMs via Libvirt RPC…", "Libvirt RPC で VM を取得中…"},
		"kvm.target_vm_lbl":      {"连接目标 (整机工作台或指定虚拟机)", "連線目標 (整機工作台或指定虛擬機)", "Target (Full Host Studio or Specific VM)", "接続対象 (ホスト全体または特定の VM)"},
		"kvm.target_whole_host":  {"[整机管理] 打开宿主机 KVM 虚拟化工作台", "[整機管理] 開啟宿主機 KVM 虛擬化工作台", "[Host Studio] Open Hypervisor KVM Workbench", "[ホスト管理] KVM 仮想化ワークベンチを開く"},
		"kvm.vm_manual_ph":       {"可直接输入虚拟机名称，或点击上方探测列表", "可直接輸入虛擬機名稱，或點擊上方探測清單", "Type VM domain name or click Fetch VM List", "VM 名を入力するか一覧を取得"},
		"kvm.default_view_lbl":   {"进入方式", "進入方式", "Entry View Mode", "接続ビュー"},
		"kvm.view_auto":          {"智能自动 (内嵌 VNC / Guest SSH 跳板 / 串口终端)", "智慧自動 (內嵌 VNC / Guest SSH 跳板 / 序列埠終端)", "Smart Auto (VNC / Guest SSH Jump / Serial)", "自動判別 (内蔵 VNC / Guest SSH / シリアル)"},
		"kvm.view_vnc":           {"内嵌图形桌面 (VNC over SSH 隧道)", "內嵌圖形桌面 (VNC over SSH 通道)", "Embedded Graphical Desktop (VNC Tunnel)", "内蔵デスクトップ (SSH VNC トンネル)"},
		"kvm.view_console":       {"带外串口救援控制台 (Libvirt Stream)", "帶外序列埠救援主控台 (Libvirt Stream)", "Out-of-Band Serial Console (Libvirt Stream)", "帯域外シリアルコンソール (Libvirt Stream)"},
		"kvm.view_ssh":           {"宿主机跳板直连客户机 SSH + SFTP", "宿主機跳板直連客體機 SSH + SFTP", "Guest OS SSH + SFTP via Host Jump", "ホスト経由ゲスト SSH + SFTP 直結"},
		"kvm.view_studio":        {"打开虚拟机配置与快照中心", "開啟虛擬機設定與快照中心", "Open VM Hardware & Snapshot Studio", "VM 設定・スナップショット管理を開く"},
		"kvm.autostart_on_open":  {"目标虚拟机未开机时自动启动", "目標虛擬機未開機時自動啟動", "Auto-start VM on connect if shut off", "停止中の場合は接続時に自動起動"},
		"kvm.guest_user_lbl":     {"客户机 SSH 账号 (跳板模式可选)", "客體機 SSH 帳號 (跳板模式可選)", "Guest SSH User (for SSH Jump)", "ゲスト SSH ユーザー (任意)"},

		// Top HUD & Workspace Quick Actions
		"kvm.btn_vnc":            {"图形界面", "圖形介面", "VNC Desktop", "VNC 画面"},
		"kvm.btn_vnc_short":      {"图形", "圖形", "VNC", "画面"},
		"kvm.btn_console":        {"串口终端", "序列埠終端", "Serial Console", "シリアル端末"},
		"kvm.btn_guest_ssh":      {"SSH 跳板连入", "SSH 跳板連入", "Guest SSH", "ゲスト SSH"},
		"kvm.btn_iso_mount":      {"挂载/换盘 ISO", "掛載/換碟 ISO", "Mount ISO", "ISO マウント"},
		"kvm.btn_config_snap":    {"配置与快照", "設定與快照", "Config & Snapshots", "設定・スナップショット"},
		"kvm.btn_config_short":   {"配置", "設定", "Config", "設定"},
		"kvm.btn_power_menu":     {"电源控制", "電源控制", "VM Power", "電源操作"},
		"kvm.btn_new_vm":         {"+ 新建虚拟机", "+ 新建虛擬機", "+ New VM", "+ 新規 VM"},

		// Lifecycle actions
		"kvm.act_start":          {"启动开机", "啟動開機", "Start VM", "起動"},
		"kvm.act_shutdown":       {"正常关机 (ACPI)", "正常關機 (ACPI)", "ACPI Shutdown", "シャットダウン (ACPI)"},
		"kvm.act_destroy":        {"强制断电 (Destroy)", "強制斷電 (Destroy)", "Force Power Off", "強制電源オフ"},
		"kvm.act_reboot":         {"重启 (ACPI)", "重啟 (ACPI)", "Reboot", "再起動"},
		"kvm.act_reset":          {"硬件强制复位 (Reset)", "硬體強制復位 (Reset)", "Hard Reset", "ハードリセット"},
		"kvm.act_pause":          {"暂停挂起 (Pause)", "暫停掛起 (Pause)", "Pause (Suspend)", "一時停止"},
		"kvm.act_resume":         {"恢复运行 (Resume)", "恢復執行 (Resume)", "Resume", "再開"},
		"kvm.act_managed_save":   {"休眠保存到磁盘", "休眠儲存至磁碟", "Hibernate (Managed Save)", "ハイバネート保存"},
		"kvm.act_undefine":       {"删除虚拟机定义", "刪除虛擬機定義", "Delete / Undefine VM", "VM 定義を削除"},
		"kvm.act_autostart_on":   {"设为宿主机开机自启", "設為宿主機開機自啟", "Enable Host Autostart", "ホスト起動時の自動起動を有効化"},
		"kvm.act_autostart_off":  {"取消宿主机开机自启", "取消宿主機開機自啟", "Disable Host Autostart", "ホスト起動時の自動起動を無効化"},

		// Studio Tabs & Inspector Sections
		"kvm.tab_overview":       {"概览与状态", "概覽與狀態", "Overview", "概要・状態"},
		"kvm.tab_compute":        {"CPU 与内存", "CPU 與記憶體", "CPU & Memory", "CPU・メモリ"},
		"kvm.tab_storage":        {"磁盘与 ISO 光驱", "磁碟與 ISO 光碟機", "Disks & CD-ROM ISO", "ディスク・ISO"},
		"kvm.tab_network":        {"网卡与端口映射", "網卡與連接埠映射", "NICs & Port Forward", "NIC・ポート転送"},
		"kvm.tab_display":        {"显示与控制台", "顯示與主控台", "Display & Console", "画面・コンソール"},
		"kvm.tab_snapshots":      {"快照时间线", "快照時間軸", "Snapshots", "スナップショット"},
		"kvm.tab_xml":            {"Domain XML 源码", "Domain XML 原始碼", "Domain XML", "Domain XML"},

		// Overview & Compute Fields
		"kvm.host_summary_fmt":   {"宿主机: %s · %s · %d 核 · %.1f GiB 内存 · Socket: %s", "宿主機: %s · %s · %d 核 · %.1f GiB 記憶體 · Socket: %s", "Host: %s · %s · %d CPUs · %.1f GiB RAM · Socket: %s", "ホスト: %s · %s · %d CPU · %.1f GiB RAM · Socket: %s"},
		"kvm.empty_vms":          {"当前宿主机暂无已定义的 KVM/QEMU 虚拟机，点击右上角「+ 新建虚拟机」即可创建。", "目前宿主機暫無已定義的 KVM/QEMU 虛擬機，點擊右上角「+ 新建虛擬機」即可建立。", "No KVM/QEMU domains defined on this host. Click '+ New VM' to create one.", "このホストには KVM/QEMU VM がありません。「+ 新規 VM」から作成できます。"},
		"kvm.lbl_state":          {"运行状态", "執行狀態", "Power State", "電源状態"},
		"kvm.lbl_uuid":           {"虚拟机 UUID", "虛擬機 UUID", "Domain UUID", "ドメイン UUID"},
		"kvm.lbl_arch_machine":   {"架构与芯片组", "架構與晶片組", "Arch & Machine", "アーキテクチャ・チップセット"},
		"kvm.lbl_firmware":       {"引导固件", "引導韌體", "Firmware", "ファームウェア"},
		"kvm.lbl_guest_ip":       {"客户机内网 IP", "客體機內網 IP", "Guest IP Address", "ゲスト内部 IP"},
		"kvm.lbl_autostart":      {"随宿主机自启", "隨宿主機自啟", "Autostart with Host", "ホスト起動時に自動起動"},
		"kvm.lbl_vcpu_cur":       {"当前分配 vCPU 核数", "目前分配 vCPU 核數", "Allocated vCPUs", "割り当て vCPU 数"},
		"kvm.lbl_vcpu_max":       {"最大热插拔 vCPU 上限", "最大熱插拔 vCPU 上限", "Max vCPUs", "最大 vCPU 上限"},
		"kvm.lbl_cpu_mode":       {"CPU 指令集模式", "CPU 指令集模式", "CPU Mode", "CPU モード"},
		"kvm.lbl_mem_cur_mib":    {"当前内存 (MiB)", "目前記憶體 (MiB)", "Current Memory (MiB)", "現在のメモリ (MiB)"},
		"kvm.lbl_mem_max_mib":    {"最大内存上限 (MiB)", "最大記憶體上限 (MiB)", "Max Memory (MiB)", "最大メモリ (MiB)"},
		"kvm.lbl_boot_order":     {"启动引导顺序 (逗号分隔: hd,cdrom,network)", "啟動引導順序 (逗號分隔: hd,cdrom,network)", "Boot Order (hd,cdrom,network)", "起動順序 (hd,cdrom,network)"},
		"kvm.lbl_boot_menu":      {"开启 BIOS/UEFI 启动菜单 (Boot Menu)", "開啟 BIOS/UEFI 啟動選單 (Boot Menu)", "Enable Interactive BIOS/UEFI Boot Menu", "BIOS/UEFI ブートメニューを有効化"},
		"kvm.btn_apply_compute":  {"保存计算与引导配置", "儲存計算與引導設定", "Apply Compute & Boot Config", "計算・起動設定を適用"},
		"kvm.compute_saved_ok":   {"[OK] 已更新虚拟机 CPU、内存与引导配置", "[OK] 已更新虛擬機 CPU、記憶體與引導設定", "[OK] Updated VM CPU, memory, and boot configuration", "[OK] VM の CPU・メモリ・起動設定を更新しました"},

		// Storage & Live CD-ROM ISO Hot-Mount
		"kvm.cdrom_section":      {"虚拟光驱 (CD-ROM) · 支持运行态实时热挂载与换盘", "虛擬光碟機 (CD-ROM) · 支援執行態即時熱掛載與換碟", "Virtual CD-ROM · Live ISO Hot-Mount & Eject", "仮想 CD-ROM · 稼働中ライブ ISO マウント/イジェクト"},
		"kvm.iso_path_ph":        {"宿主机 ISO 路径 (如 /var/lib/libvirt/images/ubuntu.iso)", "宿主機 ISO 路徑 (如 /var/lib/libvirt/images/ubuntu.iso)", "Host ISO path (e.g. /var/lib/libvirt/images/ubuntu.iso)", "ホスト上の ISO パス (例: /var/lib/libvirt/images/ubuntu.iso)"},
		"kvm.btn_browse_host":    {"浏览宿主机文件…", "瀏覽宿主機檔案…", "Browse Host Files…", "ホストファイルを参照…"},
		"kvm.btn_mount_iso":      {"热挂载 / 换盘", "熱掛載 / 換碟", "Mount / Swap ISO", "ISO をマウント"},
		"kvm.btn_eject_iso":      {"弹出光盘", "退出光碟", "Eject ISO", "イジェクト"},
		"kvm.iso_mounted_ok":     {"[OK] 已挂载 ISO 镜像: %s", "[OK] 已掛載 ISO 映像: %s", "[OK] Mounted ISO image: %s", "[OK] ISO イメージをマウントしました: %s"},
		"kvm.iso_ejected_ok":     {"[OK] 已安全弹出虚拟光驱镜像", "[OK] 已安全退出虛擬光碟機映像", "[OK] Ejected virtual CD-ROM media", "[OK] 仮想 CD-ROM をイジェクトしました"},
		"kvm.disks_section":      {"虚拟磁盘卷与存储池", "虛擬磁碟卷與儲存集區", "Virtual Disks & Storage Pools", "仮想ディスクとストレージプール"},
		"kvm.btn_add_disk":       {"+ 创建并挂载新磁盘", "+ 建立並掛載新磁碟", "+ Create & Attach Disk", "+ 新規ディスク作成・接続"},
		"kvm.btn_attach_exist":   {"附加已有磁盘文件", "附加已有磁碟檔案", "Attach Existing Disk", "既存ディスクを接続"},
		"kvm.btn_detach_disk":    {"卸载磁盘", "卸載磁碟", "Detach", "取り外す"},
		"kvm.new_vol_pool":       {"目标存储池", "目標儲存集區", "Storage Pool", "ストレージプール"},
		"kvm.new_vol_name":       {"新磁盘卷文件名", "新磁碟卷檔案名", "Volume Filename", "ボリューム名"},
		"kvm.new_vol_size_gb":    {"容量 (GiB)", "容量 (GiB)", "Capacity (GiB)", "容量 (GiB)"},
		"kvm.new_vol_bus":        {"总线类型", "匯流排類型", "Disk Bus", "バス種別"},

		// Network & Port Forward
		"kvm.nics_section":       {"虚拟网卡 (NIC) · 支持运行态插拔网线与端口转发", "虛擬網卡 (NIC) · 支援執行態插拔網路線與連接埠轉發", "Virtual NICs · Live Link State & Port Forwarding", "仮想 NIC · リンク状態切替とポート転送"},
		"kvm.btn_link_up":        {"插上网线 (Up)", "插上網路線 (Up)", "Plug Link Up", "リンク有効化"},
		"kvm.btn_link_down":      {"拔掉网线 (Down)", "拔掉網路線 (Down)", "Unplug Link Down", "リンク切断"},
		"ops.sudo_elevate_btn":    {"使用 sudo 提权连接", "使用 sudo 提權連線", "Elevate with sudo", "sudo で昇格接続"},
		"kvm.lbl_nic_source":     {"网络或网桥名称", "網路或網橋名稱", "Network / Bridge Name", "ネットワーク / ブリッジ名"},
		"kvm.btn_add_nic":        {"+ 添加网卡", "+ 新增網卡", "+ Add NIC", "+ NIC を追加"},
		"kvm.btn_remove_nic":     {"移除", "移除", "Remove", "削除"},
		"kvm.btn_fwd_port":       {"转发客户机端口到本地", "轉發客體機連接埠到本機", "Forward Guest Port Locally", "ゲストポートをローカル転送"},
		"kvm.fwd_local_port":     {"本地监听端口", "本機監聽連接埠", "Local Port", "ローカルポート"},
		"kvm.fwd_guest_port":     {"客户机目标端口", "客體機目標連接埠", "Guest Port", "ゲストポート"},
		"kvm.fwd_started_fmt":    {"[OK] 已建立 SSH 本地端口转发 127.0.0.1:%s -> %s:%s", "[OK] 已建立 SSH 本機連接埠轉發 127.0.0.1:%s -> %s:%s", "[OK] Active local port forward 127.0.0.1:%s -> %s:%s", "[OK] ローカルポート転送を開始 127.0.0.1:%s -> %s:%s"},

		// Display & Dual-Mode SPICE Compatibility
		"kvm.spice_compat_title": {"检测到 SPICE 图形协议虚拟机", "偵測到 SPICE 圖形協定虛擬機", "SPICE Graphics Virtual Machine Detected", "SPICE グラフィックス VM を検出"},
		"kvm.spice_compat_desc":  {"该虚拟机当前仅配置了 SPICE 图形协议。你可以选择一键为其附加内嵌 VNC 图形通道并在 myterm 画布中直接打开，或通过 SSH 安全回环隧道直接拉起本地 virt-viewer / remote-viewer 客户端：", "該虛擬機目前僅設定了 SPICE 圖形協定。你可以選擇一鍵為其附加內嵌 VNC 圖形通道並在 myterm 畫布中直接開啟，或透過 SSH 安全回環通道直接拉起本機 virt-viewer / remote-viewer 用戶端：", "This VM currently defines SPICE graphics only. You can either attach an embedded VNC channel in 1 click to view inside myterm, or open an encrypted SSH loopback tunnel and launch local virt-viewer / remote-viewer:", "この VM は現在 SPICE のみ設定されています。ワンクリックで内蔵 VNC チャネルを追加して myterm 内で開くか、SSH ローカルトンネル経由で virt-viewer / remote-viewer を起動できます:"},
		"kvm.btn_enable_vnc":     {"一键附加内嵌 VNC 通道并打开 (推荐)", "一鍵附加內嵌 VNC 通道並開啟 (推薦)", "Enable Embedded VNC Channel & Open (Recommended)", "内蔵 VNC チャネルを有効化して開く (推奨)"},
		"kvm.btn_spice_viewer":   {"SSH 隧道转发并拉起本地 virt-viewer", "SSH 通道轉發並拉起本機 virt-viewer", "Tunnel SPICE via SSH & Launch Local virt-viewer", "SSH トンネル経由で virt-viewer を起動"},
		"kvm.spice_tunnel_ok":    {"[OK] SPICE 安全隧道已就绪 (%s)，已尝试拉起外部客户端并复制地址", "[OK] SPICE 安全通道已就緒 (%s)，已嘗試拉起外部用戶端並複製位址", "[OK] SPICE loopback tunnel active (%s); launched viewer & copied URI", "[OK] SPICE トンネル開始 (%s)・クライアント起動＆URIコピー完了"},
		"kvm.vnc_enabled_reboot": {"[OK] 已写入内嵌 VNC 图形通道；运行中虚拟机重启后即可生效内嵌画面", "[OK] 已寫入內嵌 VNC 圖形通道；執行中虛擬機重啟後即可生效內嵌畫面", "[OK] Embedded VNC channel enabled; reboot the running VM to activate live VNC port", "[OK] 内蔵 VNC チャネルを追加しました。稼働中 VM は再起動後に有効になります"},
		"kvm.btn_reboot_open_vnc":{"立即重启并进入内嵌 VNC", "立即重啟並進入內嵌 VNC", "Reboot Now & Open Embedded VNC", "今すぐ再起動して内蔵 VNC を開く"},

		// Snapshots Timeline
		"kvm.snap_name_ph":       {"快照名称 (如 clean-install)", "快照名稱 (如 clean-install)", "Snapshot name (e.g. clean-install)", "スナップショット名 (例: clean-install)"},
		"kvm.snap_desc_ph":       {"备注说明 (可选)", "備註說明 (可選)", "Description (optional)", "説明 (任意)"},
		"kvm.btn_create_snap":    {"+ 创建快照", "+ 建立快照", "+ Take Snapshot", "+ スナップショット作成"},
		"kvm.btn_revert_snap":    {"回滚到此快照", "回滾至此快照", "Revert", "この状態に復元"},
		"kvm.btn_delete_snap":    {"删除", "刪除", "Delete", "削除"},
		"kvm.empty_snaps":        {"暂无虚拟机快照，可在上方输入名称一键创建状态检查点。", "暫無虛擬機快照，可在上方輸入名稱一鍵建立狀態檢查點。", "No snapshots yet. Enter a name above to create a checkpoint.", "スナップショットはまだありません。上から作成できます。"},

		// Domain XML & Myers Diff
		"kvm.btn_xml_diff":       {"预览变更差异 (Diff)", "預覽變更差異 (Diff)", "Preview XML Diff", "変更差分 (Diff) を表示"},
		"kvm.btn_xml_save":       {"保存并写入 Libvirt (DefineXML)", "儲存並寫入 Libvirt (DefineXML)", "Save & Apply Domain XML", "保存して Libvirt に適用"},
		"kvm.btn_xml_reload":     {"重新拉取最新 XML", "重新拉取最新 XML", "Reload Live XML", "最新の XML を再取得"},
		"kvm.xml_saved_ok":       {"[OK] Domain XML 已通过 Libvirt DefineXML 原子生效", "[OK] Domain XML 已透過 Libvirt DefineXML 原子生效", "[OK] Domain XML applied via Libvirt DefineXML", "[OK] Domain XML を Libvirt DefineXML で適用しました"},

		// Quick Create VM Wizard & Remote Host File Picker
		"kvm.wiz_title":          {"快速新建 KVM 虚拟机向导", "快速新建 KVM 虛擬機精靈", "Quick Create KVM Virtual Machine Wizard", "新規 KVM 仮想マシン作成ウィザード"},
		"kvm.wiz_subtitle":       {"自动配置 VirtIO 高性能磁盘/网卡、USB 绝对坐标平板指针、内嵌 VNC 图形通道、带外串口与 QEMU Guest Agent。", "自動設定 VirtIO 高效能磁碟/網卡、USB 絕對座標平板指標、內嵌 VNC 圖形通道、帶外序列埠與 QEMU Guest Agent。", "Automatically configures VirtIO disk/NIC, zero-drift USB tablet pointer, embedded VNC, PTY serial console, and QEMU Guest Agent.", "VirtIO ディスク/NIC、USB タブレット、内蔵 VNC、シリアルコンソール、QEMU Guest Agent を自動構成します。"},
		"kvm.wiz_name":           {"虚拟机名称", "虛擬機名稱", "VM Name", "仮想マシン名"},
		"kvm.wiz_arch":           {"CPU 架构", "CPU 架構", "Architecture", "アーキテクチャ"},
		"kvm.wiz_firmware":       {"固件模式", "韌體模式", "Firmware", "ファームウェア"},
		"kvm.wiz_disk_mode":      {"系统磁盘来源", "系統磁碟來源", "Primary Disk Source", "システムディスク"},
		"kvm.wiz_disk_new":       {"在存储池新建 qcow2 虚拟磁盘", "在儲存集區新建 qcow2 虛擬磁碟", "Create New qcow2 Volume in Storage Pool", "ストレージプールに新規 qcow2 を作成"},
		"kvm.wiz_disk_exist":     {"使用已有 qcow2 / raw 镜像文件", "使用已有 qcow2 / raw 映像檔案", "Use Existing qcow2 / raw Disk Image", "既存の qcow2 / raw イメージを使用"},
		"kvm.wiz_iso_opt":        {"安装光盘 ISO 镜像 (可选，Cloud-Init 镜像可留空)", "安裝光碟 ISO 映像 (可選，Cloud-Init 映像可留空)", "Installer ISO Image (Optional)", "インストール ISO イメージ (任意)"},
		"kvm.wiz_net_mode":       {"网络连接方式", "網路連線方式", "Network Mode", "ネットワーク接続"},
		"kvm.wiz_start_now":      {"创建后立即开机并打开内嵌图形界面", "建立後立即開機並開啟內嵌圖形介面", "Start VM immediately and open Embedded VNC", "作成後にすぐ起動して内蔵 VNC を開く"},
		"kvm.wiz_create_btn":     {"创建虚拟机", "建立虛擬機", "Create Virtual Machine", "仮想マシンを作成"},
		"kvm.rpick_title":        {"浏览宿主机镜像与存储目录", "瀏覽宿主機映像與儲存目錄", "Browse Hypervisor Images & Directories", "ホスト上のイメージ・ディレクトリを参照"},
		"kvm.rpick_select":       {"选用此文件", "選用此檔案", "Select File", "このファイルを選択"},
		"kvm.lbl_vcpu_time":      {"vCPU 与累计耗时", "vCPU 與累計耗時", "vCPU & CPU Time", "vCPU・累積時間"},
		"kvm.lbl_ram_cur_max":    {"内存 (当前 / 上限)", "記憶體 (目前 / 上限)", "Memory (Current / Max)", "メモリ (現在 / 上限)"},
		"kvm.empty_media":        {"(未挂载光盘)", "(未掛載光碟)", "(empty media)", "(未マウント)"},
		"kvm.vnc_pw_ph":          {"可选 VNC 访问密码 (留空免密)", "可選 VNC 存取密碼 (留空免密)", "Optional VNC password (blank = none)", "VNC パスワード (空欄でなし)"},
		"kvm.wiz_machine":        {"芯片组机型", "晶片組機型", "Machine Type", "マシンタイプ"},
		"kvm.new_vol_format":     {"镜像格式", "映像格式", "Image Format", "フォーマット"},
		"kvm.lbl_nic_type":       {"网络模式", "網路模式", "NIC Mode", "ネットワーク種別"},
		"kvm.lbl_nic_model":      {"网卡驱动型号", "網卡驅動型號", "Adapter Model", "アダプタモデル"},
		"kvm.display_section":    {"图形显示通道 (VNC / SPICE) 与远程控制台", "圖形顯示通道 (VNC / SPICE) 與遠端主控台", "Graphical Display Channels (VNC / SPICE)", "グラフィックス表示チャネル (VNC / SPICE)"},
		"kvm.display_headless":   {"当前虚拟机为无头模式 (Headless)，仅启用带外串口终端；可在下方一键附加内嵌 VNC 图形通道：", "目前虛擬機為無頭模式 (Headless)，僅啟用帶外序列埠終端；可在下方一鍵附加內嵌 VNC 圖形通道：", "This VM is currently headless (Serial Console only). Attach an embedded VNC channel below:", "現在ヘッドレス構成 (シリアルのみ) です。下から内蔵 VNC チャネルを追加できます:"},
		"kvm.host_res_fmt":       {"存储池: %d (%s) · 网络: %s", "儲存集區: %d (%s) · 網路: %s", "Pools: %d (%s) · Nets: %s", "プール: %d (%s) · ネット: %s"},
		"kvm.kpi_power":          {"运行与电源", "執行與電源", "Power & State", "電源・状態"},
		"kvm.kpi_compute":        {"处理器拓扑", "處理器拓撲", "vCPU Topology", "vCPU トポロジ"},
		"kvm.kpi_memory":         {"内存分配", "記憶體分配", "Memory Allocation", "メモリ割り当て"},
		"kvm.kpi_devices":        {"存储与网络设备", "儲存與網路設備", "Disks & NICs", "ディスク・NIC"},
		"kvm.kpi_dev_fmt":        {"%d 磁盘 · %d 网卡", "%d 磁碟 · %d 網卡", "%d Disk · %d NIC", "%d Disk · %d NIC"},
		"kvm.attach_exist_ph":    {"已有 qcow2 / raw 镜像路径 (如 /var/lib/libvirt/images/data.qcow2)", "已有 qcow2 / raw 映像路徑 (如 /var/lib/libvirt/images/data.qcow2)", "Existing qcow2 / raw image path on host", "ホスト上の既存 qcow2 / raw パス"},
		"kvm.spice_opt_a_badge":  {"推荐 · 内嵌画布", "推薦 · 內嵌畫布", "Recommended · Embedded", "推奨 · 内蔵画面"},
		"kvm.spice_opt_a_desc":   {"无损保留原有 SPICE 配置，同时附加 127.0.0.1 回环 VNC 通道，直接在 myterm 标签页内操控桌面", "無損保留原有 SPICE 設定，同時附加 127.0.0.1 迴環 VNC 通道，直接在 myterm 分頁內操控桌面", "Preserves existing SPICE config while attaching a loopback VNC channel directly inside myterm", "既存の SPICE 設定を保持したままループバック VNC を追加し myterm 内で直接操作します"},
		"kvm.spice_opt_b_badge":  {"外部客户端 · SSH 隧道", "外部用戶端 · SSH 通道", "External · SSH Tunnel", "外部ビューア · SSH"},
		"kvm.spice_opt_b_desc":   {"不修改虚拟机 XML 配置，建立临时加密 SSH 本地端口转发并调用本机 virt-viewer / remote-viewer", "不修改虛擬機 XML 設定，建立臨時加密 SSH 本機連接埠轉發並呼叫本機 virt-viewer / remote-viewer", "Leaves VM XML untouched; opens an encrypted SSH tunnel and launches local virt-viewer / remote-viewer", "VM 設定を変更せず SSH トンネル経由でローカルの virt-viewer / remote-viewer を起動します"},
		"kvm.kpi_auto_on":        {"开机自启: 已开启", "開機自啟: 已開啟", "Autostart: Enabled", "自動起動: 有効"},
		"kvm.kpi_auto_off":       {"开机自启: 未开启", "開機自啟: 未開啟", "Autostart: Disabled", "自動起動: 無効"},
		"kvm.kpi_no_ip":          {"暂未探测到客户机 IP", "暫未探測到客戶機 IP", "No guest IP detected", "ゲスト IP 未検出"},
		"kvm.kpi_max_fmt":        {"上限 %d MiB", "上限 %d MiB", "Max %d MiB", "上限 %d MiB"},
		"menu.dock_all_floating": {"一键归回所有悬浮与独立窗口", "一鍵歸回所有懸浮與獨立視窗", "Dock All Floating & OS Windows Back", "すべての浮遊・独立ウィンドウを戻す"},

		// Standalone KVM Studio Entry Points
		"kvm.toolkit_title":        {"KVM 虚拟化管理面板", "KVM 虛擬化管理面板", "KVM Virtualization Studio", "KVM 仮想化管理スタジオ"},
		"kvm.btn_open_host_studio": {"打开整机管理面板", "開啟整機管理面板", "Open Host KVM Studio", "ホスト管理パネルを開く"},
		"kvm.welcome_pill":         {"KVM 虚拟化管理", "KVM 虛擬化管理", "KVM Virtualization", "KVM 仮想化管理"},

		// Full-Featured NIC Configuration & Live Hot-Plug
		"kvm.nic_source_lbl":         {"网络源 (Network Source)", "網路源 (Network Source)", "Network Source", "ネットワークソース"},
		"kvm.nic_card_vnet_fmt":      {"虚拟网络 '%s'", "虛擬網路 '%s'", "Virtual network '%s'", "仮想ネットワーク '%s'"},
		"kvm.nic_src_vnet_fmt":       {"虚拟网络 '%s' : %s", "虛擬網路 '%s' : %s", "Virtual network '%s' : %s", "仮想ネットワーク '%s' : %s"},
		"kvm.nic_src_bridge_fmt":     {"桥接设备 '%s'", "橋接設備 '%s'", "Bridge device '%s'", "ブリッジデバイス '%s'"},
		"kvm.nic_src_bridge_custom":  {"桥接设备… (指定共享网桥名)", "橋接設備… (指定共享網橋名)", "Bridge device… (Specify shared device name)", "ブリッジデバイス… (名前を指定)"},
		"kvm.nic_src_macvtap_fmt":    {"Macvtap 设备 '%s'", "Macvtap 設備 '%s'", "Macvtap device '%s'", "Macvtap デバイス '%s'"},
		"kvm.nic_src_macvtap_custom": {"Macvtap 设备… (指定宿主物理网卡)", "Macvtap 設備… (指定宿主物理網卡)", "Macvtap device… (Specify host NIC)", "Macvtap デバイス… (物理 NIC を指定)"},
		"kvm.nic_src_usermode":       {"用户态网络 (SLIRP / Usermode NAT)", "使用者態網路 (SLIRP / Usermode NAT)", "Usermode networking (SLIRP)", "ユーザーモードネットワーク (SLIRP)"},
		"kvm.nic_bridge_dev_lbl":     {"共享网桥设备名", "共享網橋設備名", "Device name (Bridge)", "ブリッジデバイス名"},
		"kvm.nic_macvtap_dev_lbl":    {"宿主物理网卡名", "宿主物理網卡名", "Host interface", "ホスト物理 NIC 名"},
		"kvm.nic_macvtap_mode_lbl":   {"源模式 (Source mode)", "源模式 (Source mode)", "Source mode", "ソースモード"},
		"kvm.nic_portgroup_lbl":      {"端口组 (Portgroup, 可选)", "連接埠組 (Portgroup, 可選)", "Portgroup (Optional)", "ポートグループ (任意)"},
		"kvm.nic_ovs_chk":            {"Open vSwitch 虚拟交换机端口", "Open vSwitch 虛擬交換器連接埠", "Open vSwitch virtualport", "Open vSwitch 仮想ポート"},
		"kvm.nic_mac_lbl":            {"MAC 地址", "MAC 位址", "MAC Address", "MAC アドレス"},
		"kvm.nic_mac_gen":            {"随机生成", "隨機產生", "Generate", "自動生成"},
		"kvm.nic_link_active_chk":    {"网线已连接 (Link State Active)", "網路線已連接 (Link State Active)", "Link state: active (connected)", "リンク状態: 有効 (接続中)"},
		"kvm.nic_queues_lbl":         {"VirtIO 队列数", "VirtIO 佇列數", "VirtIO Queues", "VirtIO キュー数"},
		"kvm.nic_mtu_lbl":            {"MTU (可选)", "MTU (可選)", "MTU (Optional)", "MTU (任意)"},
		"kvm.btn_edit_nic":           {"编辑", "編輯", "Edit", "編集"},
		"kvm.btn_save_nic":           {"保存网卡修改", "儲存網卡修改", "Apply NIC Changes", "NIC 設定を保存"},
		"kvm.btn_cancel_edit":        {"取消编辑", "取消編輯", "Cancel", "キャンセル"},
		"kvm.nic_form_add_title":     {"添加虚拟网卡 (支持运行态热插拔)", "新增虛擬網卡 (支援執行態熱插拔)", "Add Virtual Network Interface (Live Hot-Plug Supported)", "仮想 NIC を追加 (稼働中ホットプラグ対応)"},
		"kvm.nic_form_edit_fmt":      {"编辑虚拟网卡 · %s", "編輯虛擬網卡 · %s", "Edit Network Interface · %s", "仮想 NIC を編集 · %s"},
		"kvm.nic_pending_reboot":     {"[OK] 已保存网卡配置 (驱动型号/MAC 变更将在下次关机启动后生效)", "[OK] 已儲存網卡設定 (驅動型號/MAC 變更將在下次關機啟動後生效)", "[OK] Saved NIC configuration (model/MAC changes take effect on next boot)", "[OK] NIC 設定を保存しました (モデル/MAC 変更は次回起動時に有効)"},

		// VNC Keymap & Scancode Mode
		"kvm.vnc_pw_lbl":         {"VNC 访问密码", "VNC 存取密碼", "VNC Password", "VNC パスワード"},
		"kvm.vnc_keymap_lbl":     {"VNC 键盘配列", "VNC 鍵盤配列", "VNC Keymap", "VNC キーマップ"},
		"kvm.vnc_keymap_auto":    {"自动硬件扫描码 (QEMU ExtKey · 推荐)", "自動硬體掃描碼 (QEMU ExtKey · 推薦)", "Auto Raw Scancode (QEMU ExtKey · Recommended)", "自動ハードウェアスキャンコード (推奨)"},
		"kvm.btn_save_vnc_cfg":   {"保存 VNC 与配列设置", "儲存 VNC 與配列設定", "Save VNC & Keymap", "VNC・キーマップを保存"},

		// Multi-Port Serial & VirtIO Console Switcher
		"kvm.serial_section":          {"串口与 VirtIO 控制台设备 · 支持多通道切换", "序列埠與 VirtIO 主控台設備 · 支援多通道切換", "Serial & VirtIO Console Devices · Multi-Port Switcher", "シリアル & VirtIO コンソール · マルチポート切替"},
		"kvm.serial_port_lbl":         {"串口通道", "序列埠通道", "Console Port", "コンソールポート"},
		"kvm.serial_switch_fmt":       {"串口: %s", "序列埠: %s", "Console: %s", "シリアル: %s"},
		"kvm.btn_open_this_serial":    {"连接此串口", "連線此序列埠", "Open Console", "このポートに接続"},
		"kvm.btn_add_serial_pty":      {"+ 添加串口 (ttyS)", "+ 新增序列埠 (ttyS)", "+ Add PTY Serial (ttyS)", "+ シリアル追加 (ttyS)"},
		"kvm.btn_add_console_virtio":  {"+ 添加 VirtIO 控制台 (hvc)", "+ 新增 VirtIO 主控台 (hvc)", "+ Add VirtIO Console (hvc)", "+ VirtIO コンソール追加 (hvc)"},
		"kvm.serial_empty":            {"当前虚拟机未定义串口或控制台设备，点击右上方可一键添加。", "目前虛擬機未定義序列埠或主控台設備，點擊右上方可一鍵新增。", "No serial or console devices configured on this VM. Add one above.", "シリアル/コンソールデバイスがありません。上から追加できます。"},
		"serial.switch_port_fmt":      {"端口: %s", "連接埠: %s", "Port: %s", "ポート: %s"},
		"serial.switch_baud_fmt":      {"%d bps", "%d bps", "%d bps", "%d bps"},

		// Unified Virtualization Studio (aligned with PVE Cluster Studio)
		"kvm.studio_title_short": {"KVM 虚拟化", "KVM 虛擬化", "KVM Studio", "KVM 仮想化"},
		"kvm.host_overview":      {"宿主机概览", "主機概覽", "Host Overview", "ホスト概要"},
		"kvm.new_host":           {"新建 KVM", "新增 KVM", "New KVM", "新規 KVM"},
		"kvm.save_bookmark":      {"保存书签", "儲存書籤", "Save Bookmark", "ブックマーク保存"},
		"kvm.saved_bookmark_ok":  {"已保存到书签", "已儲存到書籤", "Saved to Bookmarks", "ブックマークに保存しました"},
	}

	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
