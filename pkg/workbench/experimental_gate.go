/**
 * @file experimental_gate.go
 * @brief Experimental Features toggle (`ExperimentalFeatures`, default OFF) keeping the default workbench
 *        strictly focused on core terminal, Multi-Vendor S3 Object Storage, SFTP/WebDAV/FTP, local serial,
 *        SSH port forwarding, container/VM, Web screen/file sharing, and remote desktop workflows, while
 *        hiding non-core experimental subsystems until explicitly enabled in Settings.
 * @ingroup workbench
 */
package workbench

import (
	"strings"

	"myterm/pkg/protocol"
	"myterm/pkg/vault"
)

func init() {
	mergeExpCatalog := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeExpCatalog("en", map[string]string{
		"settings.sec_experimental":  "Experimental Extended Features",
		"settings.exp_toggle":        "Enable Experimental Extended Features",
		"settings.exp_desc":          "Disabled by default for a clean, focused terminal, Multi-Vendor S3 Object Storage, SFTP, local serial, remote desktop, container/VM, and Web screen/file sharing experience. Enabling unlocks: fileless in-memory remote SSH serial/telemetry agent (memfd), Serial MYTP-1 VFS, custom CRC/Framing pipeline, cross-protocol stream bridges, and embedded TFTP/VNC daemons.",
		"welcome.card_conn_std_desc": "SSH, Multi-Vendor S3, SFTP, Serial/UART, Telnet, RDP & VNC",
		"welcome.card_forward_title": "Port Forwarding & Tunnels",
		"welcome.card_forward_desc":  "SSH -L/-R/-D port mapping & SOCKS5/HTTP proxy chains",
		"menu.ssh_tunnels_panel":     "Sharing & Tunnels Panel",
		"conn.subtitle_std":          "Organize SSH, Local Serial/UART, Multi-Vendor S3 & SFTP File Transfer, Remote Desktop, and Raw TCP/UDP sessions.",
		"tunnels.no_relays_std":      "Configure local SOCKS5/HTTP proxy listeners, port forwarders, and multi-hop SSH proxy chains.",
		"workspace.welcome_sub_std":  "SSH · Local Shell · Multi-Vendor S3 (AWS/R2/OSS/COS/GCS/MinIO) · SFTP · Serial/UART · RDP/VNC",
		"relay.dialog_sub_std":       "Configure local SOCKS5/HTTP proxy listeners, port forwarders, and multi-hop SSH jump chains.",
	})

	mergeExpCatalog("zh-CN", map[string]string{
		"settings.sec_experimental":  "实验性扩展功能",
		"settings.exp_toggle":        "启用实验性扩展功能",
		"settings.exp_desc":          "默认关闭以保持纯净、专注的终端、多云 S3 对象存储管理、SFTP 传输、本地串口、远程桌面、容器虚机管理与屏幕/HTTP 临时共享体验。开启后将解锁并显示：远程 SSH 内存无落盘串口与采集代理 (memfd)、串口文件系统、分帧拆包与 CRC 管线、跨协议报文桥接以及内置 TFTP/VNC 服务。",
		"welcome.card_conn_std_desc": "SSH、多云 S3 对象存储、SFTP、本地串口 UART、Telnet、RDP 与 VNC",
		"welcome.card_forward_title": "端口转发与代理",
		"welcome.card_forward_desc":  "SSH -L/-R/-D 端口映射与 SOCKS5/HTTP 代理转发",
		"menu.ssh_tunnels_panel":     "共享与转发面板",
		"conn.subtitle_std":          "按远程终端、本地串口、远程桌面、多云 S3 / SFTP 文件传输与原始套接字分类管理会话。",
		"tunnels.no_relays_std":      "配置本地 SOCKS5 / HTTP 代理监听、端口映射与 SSH 多级跳板转发链。",
		"workspace.welcome_sub_std":  "SSH · 本地终端 · 多云 S3 对象存储 (AWS/R2/OSS/COS/GCS/MinIO) · SFTP · 串口/UART · RDP/VNC",
		"relay.dialog_sub_std":       "配置本地 SOCKS5 / HTTP 代理监听、多节点端口映射与 SSH 多级跳板转发链。",
	})

	mergeExpCatalog("zh-TW", map[string]string{
		"settings.sec_experimental":  "實驗性擴充功能",
		"settings.exp_toggle":        "啟用實驗性擴充功能",
		"settings.exp_desc":          "預設關閉以保持純淨、專注的終端機、多雲 S3 物件儲存管理、SFTP 檔案傳輸、本機序列埠、遠端桌面、容器虛機管理與螢幕/HTTP 臨時共享體驗。開啟後將解鎖並顯示：遠端 SSH 記憶體無落盤序列埠代理 (memfd)、序列埠檔案系統、分幀與 CRC 管線、跨協定橋接以及內建 TFTP/VNC 服務。",
		"welcome.card_conn_std_desc": "SSH、多雲 S3 物件儲存、SFTP、本機序列埠 UART、Telnet、RDP 與 VNC",
		"welcome.card_forward_title": "連接埠轉發與代理",
		"welcome.card_forward_desc":  "SSH -L/-R/-D 連接埠映射與 SOCKS5/HTTP 代理轉發",
		"menu.ssh_tunnels_panel":     "共享與轉發面板",
		"conn.subtitle_std":          "按遠端終端機、本機序列埠、遠端桌面、多雲 S3 / SFTP 檔案傳輸與原始通訊端分類管理工作階段。",
		"tunnels.no_relays_std":      "設定本機 SOCKS5 / HTTP 代理監聽、連接埠映射與 SSH 多級跳板轉發鏈。",
		"workspace.welcome_sub_std":  "SSH · 本機終端機 · 多雲 S3 物件儲存 (AWS/R2/OSS/COS/GCS/MinIO) · SFTP · 序列埠/UART · RDP/VNC",
		"relay.dialog_sub_std":       "設定本機 SOCKS5 / HTTP 代理監聽、多節點連接埠映射與 SSH 多級跳板轉發鏈。",
	})

	mergeExpCatalog("ja", map[string]string{
		"settings.sec_experimental":  "実験的拡張機能",
		"settings.exp_toggle":        "実験的な拡張機能を有効にする",
		"settings.exp_desc":          "標準ではオフになっており、ターミナル・マルチクラウド S3 ストレージ管理・SFTP・ローカルシリアル・リモートデスクトップ・コンテナ/VM 管理・画面/HTTP 一時共有に集中した簡潔な画面を維持します。有効にすると、リモート SSH メモリ常駐シリアルエージェント (memfd)、シリアル VFS、CRC フレーミング、クロスプロトコルブリッジ、内蔵 TFTP/VNC サービスが表示されます。",
		"welcome.card_conn_std_desc": "SSH、マルチクラウド S3、SFTP、ローカルシリアル UART、Telnet、RDP / VNC",
		"welcome.card_forward_title": "ポート転送とプロキシ",
		"welcome.card_forward_desc":  "SSH -L/-R/-D ポート転送と SOCKS5/HTTP プロキシチェーン",
		"menu.ssh_tunnels_panel":     "共有・ポート転送パネル",
		"conn.subtitle_std":          "リモート端末、ローカルシリアル、リモートデスクトップ、マルチクラウド S3 / SFTP、生ソケットを分類管理します。",
		"tunnels.no_relays_std":      "ローカル SOCKS5 / HTTP プロキシ、ポート転送、多段 SSH プロキシチェーンを構成します。",
		"workspace.welcome_sub_std":  "SSH · ローカル端末 · マルチクラウド S3 (AWS/R2/OSS/COS/GCS/MinIO) · SFTP · シリアル/UART · RDP/VNC",
		"relay.dialog_sub_std":       "ローカル SOCKS5 / HTTP プロキシ、ポート転送、多段 SSH プロキシチェーンを構成します。",
	})
}

// CoreConnFamilies lists the 5 clean connection categories available in Standard Mode.
var CoreConnFamilies = []ConnFamily{
	FamilyShell,
	FamilySerial,
	FamilyDevice,
	FamilyDesktop,
	FamilyVirt,
	FamilyVFS,
	FamilyRaw,
}

// CoreExplorerFilterFamilies lists the compact filter pills in Explorer.
var CoreExplorerFilterFamilies = []ConnFamily{
	FamilyAll,
	FamilyShell,
	FamilySerial,
	FamilyDevice,
	FamilyDesktop,
	FamilyVirt,
	FamilyVFS,
	FamilyRaw,
}

// ExperimentalEnabled reactively reports whether the user has opted into experimental extended features.
func (a *AppState) ExperimentalEnabled() bool {
	if a == nil || a.Settings == nil || a.Settings.ExperimentalFeatures == nil {
		return false
	}
	return a.Settings.ExperimentalFeatures.Get()
}

// ExperimentalEnabledPeek is the non-reactive snapshot variant of ExperimentalEnabled.
func (a *AppState) ExperimentalEnabledPeek() bool {
	if a == nil || a.Settings == nil || a.Settings.ExperimentalFeatures == nil {
		return false
	}
	return a.Settings.ExperimentalFeatures.Peek()
}

// SetExperimentalFeatures toggles experimental extended features live, syncing the remote `memfd` agent gate,
// stopping active experimental daemons when turned off, sanitizing active UI selections, and saving to vault.
func (a *AppState) SetExperimentalFeatures(enabled bool) {
	if a == nil || a.Settings == nil || a.Settings.ExperimentalFeatures == nil {
		return
	}
	a.Settings.ExperimentalFeatures.Set(enabled)
	a.ApplyExperimentalGateSideEffects(enabled)
	_ = a.SaveVault()
}

// ApplyExperimentalGateSideEffects synchronizes background services and active filter/dialog selections with enabled.
func (a *AppState) ApplyExperimentalGateSideEffects(enabled bool) {
	protocol.SetExperimentalRemoteAgentEnabled(enabled)
	if a == nil || enabled {
		return
	}

	daemonWasActive := (a.TFTPServer != nil && a.TFTPServer.IsRunning()) ||
		(a.VNCServiceUI != nil && a.VNCServiceUI.Running.Peek())
	a.StopEmbeddedVNCService()
	if a.TFTPServer != nil && a.TFTPServer.IsRunning() {
		a.TFTPServer.Stop()
		if a.TFTPRunning != nil {
			a.TFTPRunning.Set(false)
		}
	}
	if daemonWasActive && a.StatusBanner != nil {
		a.StatusBanner.Set(a.TP("app.ready"))
	}

	if a.Tabs != nil {
		for _, tab := range a.Tabs.Peek() {
			if tab == nil {
				continue
			}
			if sshSess, ok := tab.Session().(*protocol.SSHSession); ok && sshSess != nil {
				sshSess.CloseRemoteAgents()
			}
		}
	}

	if d := a.DraftState; d != nil {
		if d.SerialPicker != nil && d.SerialPicker.TargetMode.Peek() != "local" {
			d.SerialPicker.TargetMode.Set("local")
			d.SelectedScheme.Set("serial")
		}
		if d.ActiveSection != nil && d.ActiveSection.Peek() == "framing" {
			d.ActiveSection.Set("basic")
		}
	}

	if a.RelayDraft != nil && a.RelayDraft.StudioTab != nil && a.RelayDraft.StudioTab.Peek() != "chain" {
		a.RelayDraft.StudioTab.Set("chain")
	}
}

func (a *AppState) filterFamiliesByRegistry(base []ConnFamily) []ConnFamily {
	if a == nil || !a.IsModularSubset() || a.Registry == nil {
		return base
	}
	out := make([]ConnFamily, 0, len(base))
	for _, fam := range base {
		if fam == FamilyAll {
			out = append(out, fam)
			continue
		}
		if len(DriversInFamily(a.Registry, fam)) > 0 {
			out = append(out, fam)
		}
	}
	return out
}

// VisibleConnFamilies returns the connection categories visible in the New Connection dialog (reactive).
func (a *AppState) VisibleConnFamilies() []ConnFamily {
	if a.ExperimentalEnabled() {
		return a.filterFamiliesByRegistry(AllConnFamilies)
	}
	return a.filterFamiliesByRegistry(CoreConnFamilies)
}

// VisibleConnFamiliesPeek returns the connection categories visible in menus (non-reactive).
func (a *AppState) VisibleConnFamiliesPeek() []ConnFamily {
	if a.ExperimentalEnabledPeek() {
		return a.filterFamiliesByRegistry(AllConnFamilies)
	}
	return a.filterFamiliesByRegistry(CoreConnFamilies)
}

// VisibleExplorerFilterFamilies returns the filter pills visible at the top of Explorer (reactive).
func (a *AppState) VisibleExplorerFilterFamilies() []ConnFamily {
	if a.ExperimentalEnabled() {
		return a.filterFamiliesByRegistry(ExplorerFilterFamilies)
	}
	return a.filterFamiliesByRegistry(CoreExplorerFilterFamilies)
}

// IsQuickCommandVisible reports reactively whether qc should render in QuickBar under the current mode.
func (a *AppState) IsQuickCommandVisible(_ vault.QuickCommand) bool {
	return a.HasFeature(FeatQuickCmd)
}

// IsQuickCommandVisiblePeek is the non-reactive variant of IsQuickCommandVisible.
func (a *AppState) IsQuickCommandVisiblePeek(_ vault.QuickCommand) bool {
	return a.HasFeature(FeatQuickCmd)
}

// IsExperimentalBuiltInDemoBookmark identifies pre-seeded loopback lab demo bookmarks that are hidden
// when Experimental Features are disabled so first-time users see a clean, uncluttered Session Manager.
func IsExperimentalBuiltInDemoBookmark(bm Bookmark) bool {
	switch bm.ID {
	case "bm-tcp-srv", "bm-tcp-cli", "bm-udp-srv", "bm-udp-cli", "bm-udp-mcast":
		return true
	}
	return false
}

// IsBookmarkVisible reports reactively whether bm should appear in Explorer and Welcome Hub under the current mode.
func (a *AppState) IsBookmarkVisible(bm Bookmark) bool {
	if a != nil && a.IsModularSubset() && !a.IsURISchemeEnabled(ExtractURIScheme(bm.URI)) {
		return false
	}
	if a.ExperimentalEnabled() {
		return true
	}
	if IsExperimentalBuiltInDemoBookmark(bm) {
		return false
	}
	if strings.EqualFold(ExtractURIScheme(bm.URI), "serial-ssh") {
		return false
	}
	return true
}

// IsBookmarkVisiblePeek is the non-reactive variant of IsBookmarkVisible.
func (a *AppState) IsBookmarkVisiblePeek(bm Bookmark) bool {
	if a != nil && a.IsModularSubset() && !a.IsURISchemeEnabled(ExtractURIScheme(bm.URI)) {
		return false
	}
	if a.ExperimentalEnabledPeek() {
		return true
	}
	if IsExperimentalBuiltInDemoBookmark(bm) {
		return false
	}
	if strings.EqualFold(ExtractURIScheme(bm.URI), "serial-ssh") {
		return false
	}
	return true
}

// FilterCapabilitiesForMode trims experimental capabilities (Serial VFS,
// custom CRC/Framing pipeline, and cross-protocol bridges) when experimental is false,
// while preserving Containers & VMs (`AllowOpsManager`) in Standard Mode.
func FilterCapabilitiesForMode(caps SessionCapabilities, experimental bool) SessionCapabilities {
	if experimental {
		return caps
	}
	caps.AllowSerialVFS = false
	caps.AllowFraming = false
	caps.AllowBridge = false
	return caps
}
