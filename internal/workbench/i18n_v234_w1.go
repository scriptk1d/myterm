// SPDX-License-Identifier: LicenseRef-MIT-No-Anthropic AND LicenseRef-MITNC-1.1
// Copyright (c) 2026 scriptk1d

/**
 * @file i18n_v234_w1.go
 * @brief Four-locale (zh-CN, zh-TW, en, ja) localization keys for KVM VM live Host Info telemetry.
 * @ingroup workbench
 */
package workbench

func init() {
	rows := map[string][4]string{
		"host.kvm_scope":            {"KVM · VM", "KVM · VM", "KVM · VM", "KVM · VM"},
		"host.kvm_no_vm_selected":   {"请先在 KVM 工作台中选择一台虚拟机", "請先在 KVM 工作台中選擇一台虛擬機", "Select a virtual machine in KVM Studio first", "KVM ワークベンチで仮想マシンを選択してください"},
		"host.kvm_sec_vm":           {"虚拟机状态与身份", "虛擬機狀態與身分", "VM State & Identity", "VM 状態・基本情報"},
		"host.kvm_sec_compute":      {"vCPU 与内存", "vCPU 與記憶體", "vCPU & Memory", "vCPU・メモリ"},
		"host.kvm_sec_disks":        {"虚拟磁盘与光驱", "虛擬磁碟與光碟機", "Virtual Disks & CD-ROM", "仮想ディスク・CD-ROM"},
		"host.kvm_sec_nics":         {"虚拟网卡与客户机 IP", "虛擬網卡與客體機 IP", "Virtual NICs & Guest IPs", "仮想 NIC・ゲスト IP"},
		"host.kvm_sec_channels":     {"显示与控制台通道", "顯示與主控台通道", "Display & Console Channels", "画面・コンソール"},
		"host.kvm_state":            {"电源状态", "電源狀態", "Power State", "電源状態"},
		"host.kvm_dom_id":           {"Domain ID", "Domain ID", "Domain ID", "Domain ID"},
		"host.kvm_uuid":             {"UUID", "UUID", "UUID", "UUID"},
		"host.kvm_hypervisor":       {"宿主机", "宿主機", "Hypervisor", "ハイパーバイザ"},
		"host.kvm_arch_machine":     {"架构 / 机型", "架構 / 機型", "Arch / Machine", "アーキテクチャ / 機種"},
		"host.kvm_firmware":         {"引导固件", "引導韌體", "Firmware", "ファームウェア"},
		"host.kvm_autostart":        {"开机自启", "開機自啟", "Autostart", "自動起動"},
		"host.kvm_managed_save":     {"休眠镜像", "休眠映像", "Managed Save", "マネージド保存"},
		"host.kvm_yes":              {"是", "是", "Yes", "有効"},
		"host.kvm_no":               {"否", "否", "No", "無効"},
		"host.kvm_vcpu":             {"vCPU", "vCPU", "vCPU", "vCPU"},
		"host.kvm_cpu_time":         {"累计 CPU 时间", "累計 CPU 時間", "CPU Time", "累計 CPU 時間"},
		"host.kvm_memory":           {"内存 (分配 / 上限)", "記憶體 (分配 / 上限)", "Memory (Alloc / Max)", "メモリ (割当 / 最大)"},
		"host.kvm_no_disks":         {"未配置虚拟磁盘", "未設定虛擬磁碟", "No virtual disks attached", "仮想ディスクがありません"},
		"host.kvm_no_nics":          {"未配置虚拟网卡", "未設定虛擬網卡", "No virtual NICs attached", "仮想 NIC がありません"},
		"host.kvm_guest_ips":        {"客户机 IP", "客體機 IP", "Guest IPs", "ゲスト IP"},
		"host.kvm_ip_pending":       {"未探测到 (需 running + agent/DHCP)", "未探測到 (需 running + agent/DHCP)", "None detected", "未検出"},
		"host.kvm_ro":               {"只读", "唯讀", "RO", "読取専用"},
		"host.kvm_serial_console":   {"串口控制台", "序列埠主控台", "Serial Console", "シリアルコンソール"},
		"host.kvm_guest_agent":      {"QEMU Guest Agent", "QEMU Guest Agent", "QEMU Guest Agent", "QEMU Guest Agent"},
		"host.kvm_configured":       {"已配置", "已設定", "Configured", "設定済み"},
		"host.kvm_not_configured":   {"未配置", "未設定", "Not configured", "未設定"},
		"host.kvm_no_graphics":      {"未配置图形显示", "未設定圖形顯示", "No graphics device", "グラフィックなし"},
		"host.kvm_state_running":    {"RUNNING", "RUNNING", "RUNNING", "RUNNING"},
		"host.kvm_state_paused":     {"PAUSED", "PAUSED", "PAUSED", "PAUSED"},
		"host.kvm_state_shutoff":    {"SHUT OFF", "SHUT OFF", "SHUT OFF", "SHUT OFF"},
		"host.kvm_state_other":      {"OTHER", "OTHER", "OTHER", "OTHER"},
	}
	for key, tuple := range rows {
		uiCatalogs["zh-CN"][key] = tuple[0]
		uiCatalogs["zh-TW"][key] = tuple[1]
		uiCatalogs["en"][key] = tuple[2]
		uiCatalogs["ja"][key] = tuple[3]
	}
}
