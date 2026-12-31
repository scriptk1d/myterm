// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file i18n.go
 * @brief Core reactive 4-language (zh-CN, en, zh-TW, ja) localization catalog and schema translator.
 * @ingroup workbench
 */
package workbench

import (
	"os"
	"strings"

)

// LangOption describes a supported workbench UI language.
type LangOption struct {
	Tag        string // Canonical BCP 47 tag ("zh-CN", "en", "zh-TW", "ja")
	NativeName string // Endonym displayed in language menus
	ShortBadge string // Compact status bar indicator
}

// SupportedLanguages lists all built-in UI languages supported with live zero-restart switching.
func SupportedLanguages() []LangOption {
	return []LangOption{
		{Tag: "zh-CN", NativeName: "简体中文", ShortBadge: "简体中文"},
		{Tag: "en", NativeName: "English", ShortBadge: "English"},
		{Tag: "zh-TW", NativeName: "繁體中文", ShortBadge: "繁體中文"},
		{Tag: "ja", NativeName: "日本語", ShortBadge: "日本語"},
	}
}

// SupportedLanguageTags returns BCP 47 tags for mygo.App.SetLanguages.
func SupportedLanguageTags() []string {
	opts := SupportedLanguages()
	tags := make([]string, 0, len(opts))
	for _, o := range opts {
		tags = append(tags, o.Tag)
	}
	return tags
}

// DetectSystemLanguage inspects MYTERM_LANG / POSIX locale environment variables via MyGo's CLDR matcher.
func DetectSystemLanguage() string {
	for _, envKey := range []string{"MYTERM_LANG", "MYGO_LOCALE", "LC_ALL", "LC_MESSAGES", "LANGUAGE", "LANG"} {
		raw := strings.TrimSpace(os.Getenv(envKey))
		if raw == "" {
			continue
		}
		first, _, _ := strings.Cut(raw, ":")
		norm := normalizeBCP47Tag(first)
		if norm == "" {
			continue
		}
		if matched := NormalizeSupportedLanguage(norm); matched != "" {
			return matched
		}
	}
	return "zh-CN"
}

// NormalizeSupportedLanguage maps any BCP 47 / POSIX locale tag onto one of myterm's supported languages.
func NormalizeSupportedLanguage(tag string) string {
	norm := normalizeBCP47Tag(tag)
	if norm == "" {
		return "zh-CN"
	}
	if m := matchSupportedBCP47Tag(norm, SupportedLanguageTags()); m != "" {
		return m
	}
	low := strings.ToLower(norm)
	switch {
	case strings.Contains(low, "hant") || strings.Contains(low, "tw") || strings.Contains(low, "hk"):
		return "zh-TW"
	case strings.HasPrefix(low, "zh"):
		return "zh-CN"
	case strings.HasPrefix(low, "ja"):
		return "ja"
	case strings.HasPrefix(low, "en"):
		return "en"
	default:
		return "en"
	}
}

// LanguageShortBadge returns the display name of tag.
func LanguageShortBadge(tag string) string {
	for _, opt := range SupportedLanguages() {
		if opt.Tag == tag {
			return opt.ShortBadge
		}
	}
	return tag
}

// LanguageNativeDisplayName returns the human-friendly native endonym for a BCP 47 language tag
// (mapping BCP 47 locale tags such as "zh-CN", "en", "zh-TW", and "ja" to their native endonyms).
func LanguageNativeDisplayName(tag string) string {
	norm := NormalizeSupportedLanguage(tag)
	for _, opt := range SupportedLanguages() {
		if opt.Tag == tag || opt.Tag == norm {
			return opt.NativeName
		}
	}
	return tag
}

// T performs a reactive translation lookup bound to a.Locale.Get() so every UI widget calling app.T(...)
// updates in-place immediately when the user switches language.
func (a *AppState) T(key string) string {
	lang := "zh-CN"
	if a != nil && a.Locale != nil {
		lang = a.Locale.Get()
	}
	return LookupTranslation(lang, key)
}

// TP performs a non-reactive (Peek) translation lookup for imperative handlers and status banners.
func (a *AppState) TP(key string) string {
	lang := "zh-CN"
	if a != nil && a.Locale != nil {
		lang = a.Locale.Peek()
	}
	return LookupTranslation(lang, key)
}

// LookupTranslation resolves key in lang with automatic fallback to English ("en").
func LookupTranslation(lang, key string) string {
	if table, ok := uiCatalogs[lang]; ok {
		if val, found := table[key]; found {
			return val
		}
	}
	if val, found := uiCatalogs["en"][key]; found {
		return val
	}
	return key
}

func newPreallocatedUICatalogs(base map[string]map[string]string) map[string]map[string]string {
	out := make(map[string]map[string]string, len(base))
	for lang, src := range base {
		dst := make(map[string]string, 3600)
		for k, v := range src {
			dst[k] = v
		}
		out[lang] = dst
	}
	return out
}

var uiCatalogs = newPreallocatedUICatalogs(map[string]map[string]string{
	"en": {
		"app.window_title":         "myterm — Universal Protocol & Raw Workbench",
		"app.ready":                "Ready",
		"shell.local_default":      "Local Shell",
		"menu.app_button":          "Application Menu",
		"menu.session":             "Session",
		"menu.view":                "View",
		"menu.panels":              "Panels",
		"menu.tools":               "Tools",
		"menu.language":            "Interface Language",
		"menu.new_conn":            "New Protocol Connection…",
		"menu.new_shell":           "New Local Login Shell",
		"menu.tunnel_chain":        "Tunnel & Chain Forwarding…",
		"menu.saved_bookmarks":     "Saved Bookmarks",
		"menu.save_vault":          "Save Active Editor / Vault",
		"menu.close_tab":           "Close Active Tab",
		"menu.close_others":        "Close Other Tabs",
		"menu.quit":                "Quit myterm",
		"menu.cmd_palette":         "Command Palette…",
		"menu.find":                "Find in Session…",
		"menu.local_composer":      "Local Command Composer Bar",
		"menu.compact_header":      "Merge Menu into Tab Bar (Single-Bar Header)",
		"menu.show_top_bar":        "Show Top Title & Menu Bar",
		"menu.focus_mode":          "Focus Mode",
		"menu.theme":               "Unified Color Theme",
		"menu.browse_themes":       "Browse All Color Themes…",
		"menu.left_dock":           "Left Dock",
		"menu.bottom_dock":         "Bottom Dock",
		"menu.right_dock":          "Right Dock",
		"menu.reset_layout":        "Reset Default Panel Layout",
		"menu.show_focus":          "Show / Focus",
		"menu.dock_to":             "Dock to ",
		"menu.hide_panel":          "Hide ",
		"menu.summon_here":         "Summon Panel Here",
		"menu.tunnels_tftp":        "Web Share, Tunnels & TFTP",
		"menu.quickbar":            "QuickBar Snippets & Macros",
		"menu.loopback_lab":        "Launch TCP + CRC16 Loopback Lab (:9000)",
		"menu.lock_screen":         "Lock Workbench Screen",
		"header.tunnels":           "Relay & Tunnels",
		"header.focus":             "Focus Mode",
		"win.minimize":             "Minimize",
		"win.maximize":             "Maximize",
		"win.restore":              "Restore",
		"win.close":                "Close",
		"panel.explorer":           "Explorer",
		"panel.filer":              "Filer",
		"panel.outline":            "Outline",
		"panel.quickbar":           "QuickBar",
		"panel.tunnels":            "Tunnels",
		"panel.peers":              "Peers",
		"panel.host":               "Host Info",
		"menu.host_info":           "Host System Monitor",
		"filer.show_hidden":        "Show Hidden Files (.*)",
		"filer.hide_hidden":        "Hide Hidden Files (.*)",
		"explorer.connect_vfs":     "Open Remote VFS Filer",
		"peers.unsupported":        "Peer list applies only to listener/server sessions (tcp-listen, udp-listen, unix-listen).",
		"host.auto":                "Auto (3s)",
		"host.refresh":             "Refresh Host Status",
		"host.probe_err":           "Host telemetry probe error",
		"host.loading":             "Collecting host CPU, memory, disk, and network status…",
		"host.unsupported_title":   "Host OS Telemetry Unavailable",
		"host.unsupported_sub":     "System CPU, disk space, and NIC status are available on SSH and Local Shell sessions.",
		"host.sec_system":          "System & Kernel",
		"host.sec_resources":       "CPU & Memory",
		"host.sec_disks":           "Disk Space",
		"host.sec_network":         "Network Interfaces",
		"host.hostname":            "Hostname",
		"host.endpoint":            "Endpoint",
		"host.os":                  "OS",
		"host.kernel":              "Kernel",
		"host.uptime":              "Uptime",
		"host.load":                "Load Avg",
		"host.ram":                 "Memory",
		"host.free":                "Free",
		"host.no_disks":            "No mounted block filesystems detected",
		"host.no_nets":             "No active network interfaces detected",
		"host.updated":             "Updated",
		"history.tooltip":          "Command History (Up/Down or click to insert)",
		"history.empty":            "No command history yet",
		"history.clear":            "Clear Command History",
		"history.suggest_label":    "History:",
		"history.click_complete":   "Click to complete command",
		"zone.left_top":            "Left Top",
		"zone.left_bottom":         "Left Bottom",
		"zone.right_top":           "Right Top",
		"zone.right_bottom":        "Right Bottom",
		"zone.bottom":              "Bottom Dock",
		"zone.hidden":              "Hidden",
		"dock.drop_here":           "⇥ Drop panel → ",
		"dock.drag_tip":            " (Drag to move · Right-click for dock options)",
		"explorer.filter":          "Filter sessions…",
		"explorer.connect":         "Connect",
		"explorer.connect_vt":      "Connect in VT Terminal",
		"explorer.connect_hex":     "Connect in Hex Analyzer",
		"explorer.connect_split":   "Connect in Split (VT + Hex)",
		"explorer.remove":          "Remove Bookmark",
		"filer.filter":             "Filter files…",
		"filer.folder_name":        "Folder name…",
		"filer.create":             "Create",
		"filer.col_name":           "Name",
		"filer.col_size":           "Size",
		"filer.open_dir":           "Open Directory",
		"filer.edit_code":          "Edit in Built-in Code Editor",
		"filer.download":           "Download File…",
		"filer.upload":             "Upload File(s) Here…",
		"filer.new_folder":         "New Folder…",
		"filer.refresh":            "Refresh",
		"filer.switch_local":       "Switch to Local Filesystem",
		"filer.delete":             "Delete ",
		"outline.filter":           "Filter outline…",
		"outline.no_session":       "No active session",
		"outline.empty":            "No outline items yet",
		"outline.clear":            "Clear Session Outline",
		"quickbar.hint":            "Click snippet to send (respects Sync Input)",
		"quickbar.add":             "+ Snippet",
		"quickbar.label_ph":        "Button label…",
		"quickbar.payload_ph":      "Shell command or Hex bytes (e.g. 01 03 00 00 00 0A)…",
		"quickbar.hex_frame":       "Hex Frame",
		"quickbar.save":            "Save",
		"quickbar.send":            "Send to Active Session",
		"quickbar.copy_composer":   "Copy Payload into Packet Composer",
		"quickbar.delete":          "Delete Snippet",
		"peers.empty":              "No connected remote peers",
		"tunnels.chain_title":      "Tunnels & Forwarding Chains",
		"tunnels.new_relay":        "+ Relay",
		"tunnels.no_relays":        "Configure SOCKS5/HTTP proxies, multi-node port forwarders, multi-hop chains, or cross-protocol bridges.",
		"tunnels.tab_bridge_title": "Live Tab ↔ Tab Cross-Bridge",
		"tunnels.bridge_tabs_btn":  "Bridge Open Tabs",
		"tunnels.need_two_tabs":    "Open at least 2 protocol/shell tabs to cross-patch live sessions.",
		"tunnels.ssh_title":        "SSH Port Forwarding (-L / -R / -D)",
		"tunnels.ssh_hint":         "Connect or select an SSH tab to add Local (-L), Remote (-R), or SOCKS5 (-D) tunnels.",
		"tunnels.ssh_add":          "Add SSH Tunnel",
		"tunnels.tftp_title":       "Embedded TFTP Daemon",
		"tunnels.tftp_wrq":         "Allow WRQ Uploads",
		"tunnels.start":            "Start",
		"tunnels.stop":             "Stop",
		"tunnels.pause":            "Pause",
		"tunnels.resume":           "Resume",
		"workspace.welcome_sub":    "SSH · RDP/VNC · SFTP · FTP/FTPS · TFTP · Serial/UART · Telnet · WebSocket · Unix · Multi-Hop Tunnels",
		"workspace.save_editor":    "Save (Cmd+S)",
		"workspace.find_ph":        "Find in terminal scrollback…",
		"workspace.prev":           "Prev",
		"workspace.next":           "Next",
		"workspace.local_ph":       "Type line locally (broadcasts across active Sync Input channel) and press Enter…",
		"workspace.send":           "Send",
		"workspace.hex_filter_ph":  "Filter Hex, ASCII, Peer IP, or CRC…",
		"workspace.follow":         "Follow",
		"workspace.pause":          "Pause",
		"workspace.clear":          "Clear",
		"workspace.broadcast":      "Broadcast",
		"workspace.auto_reply":     "Auto-Reply",
		"workspace.hex_empty_hint": "Select a packet frame above to inspect byte offsets and 16-byte Hex/ASCII dump.",
		"status.panels":            "Panels",
		"status.remote_mode":       "Remote Mode",
		"status.local_mode":        "Local Mode",
		"status.sync_off":          "Sync: Off",
		"status.sync_ch":           "Sync: Ch ",
		"status.lock":              "Lock",
		"conn.title":               "New Multi-Protocol Session",
		"conn.subtitle":            "SSH, SFTP, FTP/FTPS, TFTP, Serial/UART, Telnet, WebSocket, Unix, and Raw TCP/UDP.",
		"conn.tab_basic":           "Connection",
		"conn.tab_framing":         "Framing & CRC",
		"conn.tab_proxy":           "Proxy & TLS",
		"conn.driver":              "Protocol Driver",
		"conn.scheme":              "URI Scheme",
		"conn.init_view":           "Initial View",
		"conn.display_name":        "Session Display Name (Optional)",
		"conn.display_name_ph":     "e.g. Prod Bastion SSH / FPGA UART / AFDX UDP Telemetry",
		"conn.upstream_proxy":      "Upstream Tunnel / ProxyJump",
		"conn.wrap_tls":            "Wrap Stream in TLS 1.2/1.3",
		"conn.tls_skip_verify":     "Allow Self-Signed Cert",
		"conn.uri_preview":         "Canonical Session URI Preview",
		"conn.save_vault":          "Save to Explorer Vault",
		"conn.cancel":              "Cancel",
		"conn.connect":             "Connect Session",
		"conn.close":               "Close",
		"relay.dialog_title":       "Multi-Protocol Tunnel & Forwarding Chain Studio",
		"relay.dialog_sub":         "Bidirectional or simplex packet/stream forwarding across TCP, UDP, Serial, WebSocket, Unix, and SSH Jump tunnels.",
		"relay.mode_uri":           "Cross-Protocol Stream Bridge",
		"relay.mode_tabs":          "Open Tab ↔ Open Tab Bridge",
		"relay.presets":            "Quick Presets",
		"relay.rule_name":          "Relay Pipeline Name",
		"relay.endpoint_a":         "Endpoint A (Source / Listener URI)",
		"relay.endpoint_b":         "Endpoint B (Target / Peer URI)",
		"relay.pick_from":          "Fill from Bookmark / Tab",
		"relay.direction":          "Forwarding Direction",
		"relay.framer_a":           "Endpoint A Framing / CRC",
		"relay.framer_b":           "Endpoint B Framing / CRC",
		"relay.jump_a":             "Endpoint A Upstream SSH Tunnel",
		"relay.jump_b":             "Endpoint B Upstream SSH Tunnel",
		"relay.broadcast":          "Broadcast to all connected clients on server endpoints",
		"relay.auto_reconnect":     "Auto-reconnect automatically on disconnect",
		"relay.save_rule":          "Save Rule to Vault",
		"relay.route_preview":      "Live Multi-Hop Route Topology",
		"relay.start_btn":          "Start Stream Bridge",
		"relay.tab_a":              "Left Session Tab (Side A)",
		"relay.tab_b":              "Right Session Tab (Side B)",
		"relay.start_tab_bridge":   "Start Live Tab Bridge",
		"lock.title":               "Workbench Locked (AES-256-GCM Vault)",
		"lock.subtitle":            "Enter your Master Password to unlock sessions (or set one for encrypted vault storage).",
		"lock.placeholder":         "Master Password…",
		"lock.unlock_btn":          "Unlock / Encrypt Vault",
	},
	"zh-CN": {
		"app.window_title":         "myterm — 全协议终端与报文转发工作台",
		"app.ready":                "就绪",
		"shell.local_default":      "本地终端",
		"menu.app_button":          "应用主菜单",
		"menu.session":             "会话",
		"menu.view":                "视图",
		"menu.panels":              "面板",
		"menu.tools":               "工具",
		"menu.language":            "界面语言 (Language)",
		"menu.new_conn":            "新建多协议连接…",
		"menu.new_shell":           "新建本地终端",
		"menu.tunnel_chain":        "隧道与链式转发…",
		"menu.saved_bookmarks":     "已保存会话书签",
		"menu.save_vault":          "保存当前编辑器 / 配置库",
		"menu.close_tab":           "关闭当前标签页",
		"menu.close_others":        "关闭其他标签页",
		"menu.quit":                "退出 myterm",
		"menu.cmd_palette":         "命令面板…",
		"menu.find":                "在会话中查找…",
		"menu.local_composer":      "底部本地命令输入栏",
		"menu.compact_header":      "合并菜单至标签栏 (单栏极简顶部)",
		"menu.show_top_bar":        "恢复顶部独立菜单标题栏",
		"menu.focus_mode":          "专注模式",
		"menu.theme":               "一体化配色主题",
		"menu.browse_themes":       "浏览全部配色主题…",
		"menu.left_dock":           "左侧停靠栏",
		"menu.bottom_dock":         "底部停靠栏",
		"menu.right_dock":          "右侧停靠栏",
		"menu.reset_layout":        "重置默认面板布局",
		"menu.show_focus":          "显示 / 聚焦",
		"menu.dock_to":             "停靠至 ",
		"menu.hide_panel":          "隐藏 ",
		"menu.summon_here":         "将其他面板调至此区域",
		"menu.tunnels_tftp":        "Web 共享、链式隧道与本地服务",
		"menu.quickbar":            "快捷指令与报文宏",
		"menu.loopback_lab":        "启动 TCP + CRC16 回环实验室 (:9000)",
		"menu.lock_screen":         "锁定工作台屏幕",
		"header.tunnels":           "隧道转发",
		"header.focus":             "专注模式",
		"win.minimize":             "最小化",
		"win.maximize":             "最大化",
		"win.restore":              "向下还原",
		"win.close":                "关闭",
		"panel.explorer":           "会话管理",
		"panel.filer":              "文件管理",
		"panel.outline":            "大纲跳转",
		"panel.quickbar":           "快捷指令",
		"panel.tunnels":            "隧道转发",
		"panel.peers":              "在线节点",
		"panel.host":               "主机状态",
		"menu.host_info":           "主机状态监控 (磁盘/网络)",
		"filer.show_hidden":        "显示隐藏文件 (.*)",
		"filer.hide_hidden":        "隐藏以 . 开头的文件",
		"explorer.connect_vfs":     "打开远程文件管理器",
		"peers.unsupported":        "在线节点列表仅适用于服务端监听会话 (tcp-listen / udp-listen / unix-listen)。",
		"host.auto":                "自动刷新",
		"host.refresh":             "立即刷新主机信息",
		"host.probe_err":           "主机状态采集失败",
		"host.loading":             "正在采集主机 CPU、内存、磁盘空间与网络接口信息…",
		"host.unsupported_title":   "当前协议不支持操作系统级主机监控",
		"host.unsupported_sub":     "主机磁盘空间、网卡流量、CPU 与内存监控适用于 SSH 远程主机与本地终端会话。",
		"host.sec_system":          "系统与内核概览",
		"host.sec_resources":       "CPU 与内存占用",
		"host.sec_disks":           "磁盘空间",
		"host.sec_network":         "网络接口与流量",
		"host.hostname":            "主机名",
		"host.endpoint":            "连接地址",
		"host.os":                  "操作系统",
		"host.kernel":              "内核架构",
		"host.uptime":              "运行时长",
		"host.load":                "系统负载",
		"host.ram":                 "物理内存",
		"host.free":                "可用",
		"host.no_disks":            "未检测到挂载的磁盘分区",
		"host.no_nets":             "未检测到活动网络接口",
		"host.updated":             "更新时间",
		"history.tooltip":          "历史命令提示 (支持 ↑/↓ 键切换或点击补全)",
		"history.empty":            "暂无历史命令记录",
		"history.clear":            "清空命令历史记录",
		"history.suggest_label":    "历史提示:",
		"history.click_complete":   "点击自动补全该历史命令",
		"zone.left_top":            "左上区域",
		"zone.left_bottom":         "左下区域",
		"zone.right_top":           "右上区域",
		"zone.right_bottom":        "右下区域",
		"zone.bottom":              "底部停靠栏",
		"zone.hidden":              "已隐藏",
		"dock.drop_here":           "⇥ 拖放面板至此 → ",
		"dock.drag_tip":            "（拖拽可自由移动位置 · 右键调整停靠布局）",
		"explorer.filter":          "筛选会话或地址…",
		"explorer.connect":         "连接会话",
		"explorer.connect_vt":      "以 VT 终端模式打开",
		"explorer.connect_hex":     "以 Hex 报文分析器打开",
		"explorer.connect_split":   "以双栏分屏 (VT + Hex) 打开",
		"explorer.remove":          "删除书签",
		"filer.filter":             "筛选文件名…",
		"filer.folder_name":        "新建文件夹名称…",
		"filer.create":             "创建",
		"filer.col_name":           "名称",
		"filer.col_size":           "大小",
		"filer.open_dir":           "打开目录",
		"filer.edit_code":          "在内置代码编辑器中打开",
		"filer.download":           "下载文件…",
		"filer.upload":             "上传文件至当前目录…",
		"filer.new_folder":         "新建文件夹…",
		"filer.refresh":            "刷新目录",
		"filer.switch_local":       "切换回本地文件系统",
		"filer.delete":             "删除 ",
		"outline.filter":           "筛选命令与事件大纲…",
		"outline.no_session":       "暂无活动会话",
		"outline.empty":            "暂无大纲跳转记录",
		"outline.clear":            "清空当前会话大纲",
		"quickbar.hint":            "点击直接发送指令/Hex 帧（支持多标签同步广播）",
		"quickbar.add":             "+ 新增宏",
		"quickbar.label_ph":        "按钮名称…",
		"quickbar.payload_ph":      "Shell 命令或 Hex 字节 (如 01 03 00 00 00 0A)…",
		"quickbar.hex_frame":       "Hex 十六进制帧",
		"quickbar.save":            "保存",
		"quickbar.send":            "发送至当前活动会话",
		"quickbar.copy_composer":   "填入底部报文发送器",
		"quickbar.delete":          "删除快捷指令",
		"peers.empty":              "当前无已连接的远端客户端",
		"tunnels.chain_title":      "隧道代理与多级转发链",
		"tunnels.new_relay":        "+ 新建转发",
		"tunnels.no_relays":        "支持任意协议 URI ↔ URI 互转（如串口↔TCP、UDP↔TCP、SSH 跳板）或已开标签页互转。",
		"tunnels.tab_bridge_title": "已打开标签页实时互转 (Tab ↔ Tab)",
		"tunnels.bridge_tabs_btn":  "建立标签页互转",
		"tunnels.need_two_tabs":    "请至少打开 2 个会话标签页以建立实时流量互转桥接。",
		"tunnels.ssh_title":        "SSH 端口转发 (-L / -R / -D)",
		"tunnels.ssh_hint":         "连接或选中一个 SSH 会话标签页以添加本地 (-L)、远程 (-R) 或动态 SOCKS5 (-D) 隧道。",
		"tunnels.ssh_add":          "添加 SSH 隧道",
		"tunnels.tftp_title":       "内嵌 TFTP 固件服务",
		"tunnels.tftp_wrq":         "允许 WRQ 上传写入",
		"tunnels.start":            "启动",
		"tunnels.stop":             "停止",
		"tunnels.pause":            "暂停",
		"tunnels.resume":           "恢复",
		"workspace.welcome_sub":    "SSH · RDP/VNC · SFTP · FTP/FTPS · TFTP · 串口/UART · Telnet · WebSocket · Unix · 多级链式隧道",
		"workspace.save_editor":    "保存文件 (Cmd+S)",
		"workspace.find_ph":        "在终端回滚历史中搜索…",
		"workspace.prev":           "上一个",
		"workspace.next":           "下一个",
		"workspace.local_ph":       "本地编辑整行命令（支持多标签同步输入广播），回车发送…",
		"workspace.send":           "发送",
		"workspace.hex_filter_ph":  "筛选 Hex、ASCII、对端 IP 或 CRC…",
		"workspace.follow":         "自动跟随",
		"workspace.pause":          "暂停抓包",
		"workspace.clear":          "清空",
		"workspace.broadcast":      "广播全发",
		"workspace.auto_reply":     "自动应答",
		"workspace.hex_empty_hint": "点击上方数据帧即可查看字节偏移与 16 字节对齐的 Hex/ASCII 详情。",
		"status.panels":            "面板布局",
		"status.remote_mode":       "直连模式",
		"status.local_mode":        "本地行编",
		"status.sync_off":          "同步: 关",
		"status.sync_ch":           "同步: 通道 ",
		"status.lock":              "锁定",
		"conn.title":               "新建多协议连接会话",
		"conn.subtitle":            "统一支持 SSH、SFTP、FTP/FTPS、TFTP、串口 UART、Telnet、WebSocket、Unix 与 Raw TCP/UDP。",
		"conn.tab_basic":           "基础连接参数",
		"conn.tab_framing":         "分帧拆包与 CRC",
		"conn.tab_proxy":           "跳板代理与 TLS",
		"conn.driver":              "协议驱动",
		"conn.scheme":              "URI 协议模式",
		"conn.init_view":           "初始工作视图",
		"conn.display_name":        "会话显示名称（可选）",
		"conn.display_name_ph":     "例如：生产跳板机 SSH / FPGA 调试串口 / AFDX UDP 遥测",
		"conn.upstream_proxy":      "上游跳板隧道 / SOCKS5 代理",
		"conn.wrap_tls":            "使用 TLS 1.2/1.3 加密流封装",
		"conn.tls_skip_verify":     "允许自签名证书",
		"conn.uri_preview":         "标准会话 URI 实时预览",
		"conn.save_vault":          "保存至会话管理加密库",
		"conn.cancel":              "取消",
		"conn.connect":             "立即连接",
		"conn.close":               "关闭",
		"relay.dialog_title":       "多协议隧道、链式代理与端口转发工作台",
		"relay.dialog_sub":         "支持 SOCKS5/HTTP 双栈代理、多节点负载均衡与主备容灾端口转发、多级跳板转发链，以及跨协议流/串口实时桥接。",
		"relay.mode_uri":           "跨协议流与串口桥接",
		"relay.mode_tabs":          "已打开标签页 ↔ 标签页实时桥接",
		"relay.presets":            "常用转发模板",
		"relay.rule_name":          "转发规则名称",
		"relay.endpoint_a":         "端点 A（监听端 / 源协议 URI）",
		"relay.endpoint_b":         "端点 B（目标端 / 对端协议 URI）",
		"relay.pick_from":          "从书签或活动标签页填入",
		"relay.direction":          "数据流向模式",
		"relay.framer_a":           "端点 A 分帧与 CRC 适配",
		"relay.framer_b":           "端点 B 分帧与 CRC 适配",
		"relay.jump_a":             "端点 A 经由 SSH 跳板隧道",
		"relay.jump_b":             "端点 B 经由 SSH 跳板隧道",
		"relay.broadcast":          "服务端模式下向所有已连接客户端广播分发",
		"relay.auto_reconnect":     "连接断开后自动重连守护",
		"relay.save_rule":          "保存转发规则至配置库",
		"relay.route_preview":      "多级转发路径拓扑实时预览",
		"relay.start_btn":          "启动跨协议桥接",
		"relay.tab_a":              "左侧会话标签页 (端点 A)",
		"relay.tab_b":              "右侧会话标签页 (端点 B)",
		"relay.start_tab_bridge":   "启动标签页实时互转",
		"lock.title":               "工作台已锁定 (AES-256-GCM 加密保护)",
		"lock.subtitle":            "请输入主密码以解锁已保存会话（首次输入将设为主加密密码）。",
		"lock.placeholder":         "输入主密码…",
		"lock.unlock_btn":          "解锁 / 启用加密库",
	},
	"zh-TW": {
		"app.window_title":         "myterm — 全協定終端與封包轉發工作台",
		"app.ready":                "就緒",
		"shell.local_default":      "本機終端",
		"menu.app_button":          "應用主選單",
		"menu.session":             "連線",
		"menu.view":                "檢視",
		"menu.panels":              "面板",
		"menu.tools":               "工具",
		"menu.language":            "介面語言 (Language)",
		"menu.new_conn":            "新增多協定連線…",
		"menu.new_shell":           "新增本機終端",
		"menu.tunnel_chain":        "通道與鏈式轉發…",
		"menu.saved_bookmarks":     "已儲存連線書籤",
		"menu.save_vault":          "儲存目前編輯器 / 設定庫",
		"menu.close_tab":           "關閉目前分頁",
		"menu.close_others":        "關閉其他分頁",
		"menu.quit":                "離開 myterm",
		"menu.cmd_palette":         "命令面板…",
		"menu.find":                "在連線中尋找…",
		"menu.local_composer":      "底部本機命令輸入列",
		"menu.compact_header":      "合併選單至分頁列 (單列極簡頂部)",
		"menu.show_top_bar":        "恢復頂部獨立選單標題列",
		"menu.focus_mode":          "專注模式",
		"menu.theme":               "一體化配色主題",
		"menu.browse_themes":       "瀏覽全部配色主題…",
		"menu.left_dock":           "左側停靠區",
		"menu.bottom_dock":         "底部停靠區",
		"menu.right_dock":          "右側停靠區",
		"menu.reset_layout":        "重設預設面板配置",
		"menu.show_focus":          "顯示 / 聚焦",
		"menu.dock_to":             "停靠至 ",
		"menu.hide_panel":          "隱藏 ",
		"menu.summon_here":         "將其他面板調至此區域",
		"menu.tunnels_tftp":        "Web 分享、鏈式通道與本機服務",
		"menu.quickbar":            "快捷指令與封包巨集",
		"menu.loopback_lab":        "啟動 TCP + CRC16 迴路實驗室 (:9000)",
		"menu.lock_screen":         "鎖定工作台畫面",
		"header.tunnels":           "通道轉發",
		"header.focus":             "專注模式",
		"win.minimize":             "最小化",
		"win.maximize":             "最大化",
		"win.restore":              "還原",
		"win.close":                "關閉",
		"panel.explorer":           "連線管理",
		"panel.filer":              "檔案管理",
		"panel.outline":            "大綱跳轉",
		"panel.quickbar":           "快捷指令",
		"panel.tunnels":            "通道轉發",
		"panel.peers":              "連線節點",
		"panel.host":               "主機狀態",
		"menu.host_info":           "主機狀態監控 (磁碟/網路)",
		"filer.show_hidden":        "顯示隱藏檔案 (.*)",
		"filer.hide_hidden":        "隱藏以 . 開頭的檔案",
		"explorer.connect_vfs":     "開啟遠端檔案管理器",
		"peers.unsupported":        "連線節點列表僅適用於伺服器監聽工作階段。",
		"host.auto":                "自動重新整理",
		"host.refresh":             "立即重新整理主機資訊",
		"host.probe_err":           "主機狀態擷取失敗",
		"host.loading":             "正在擷取主機 CPU、記憶體、磁碟空間與網路介面資訊…",
		"host.unsupported_title":   "目前協定不支援主機系統監控",
		"host.unsupported_sub":     "主機磁碟空間、網路介面、CPU 與記憶體監控適用於 SSH 與本機終端機。",
		"host.sec_system":          "系統與核心概覽",
		"host.sec_resources":       "CPU 與記憶體使用率",
		"host.sec_disks":           "磁碟空間",
		"host.sec_network":         "網路介面與流量",
		"host.hostname":            "主機名稱",
		"host.endpoint":            "連線位址",
		"host.os":                  "作業系統",
		"host.kernel":              "核心架構",
		"host.uptime":              "執行時間",
		"host.load":                "系統負載",
		"host.ram":                 "實體記憶體",
		"host.free":                "可用",
		"host.no_disks":            "未偵測到掛載的磁碟分割區",
		"host.no_nets":             "未偵測到活動網路介面",
		"host.updated":             "更新時間",
		"history.tooltip":          "歷史命令提示 (支援 ↑/↓ 切換或點擊補全)",
		"history.empty":            "尚無歷史命令記錄",
		"history.clear":            "清除命令歷史記錄",
		"history.suggest_label":    "歷史提示:",
		"history.click_complete":   "點擊自動補全命令",
		"zone.left_top":            "左上區域",
		"zone.left_bottom":         "左下區域",
		"zone.right_top":           "右上區域",
		"zone.right_bottom":        "右下區域",
		"zone.bottom":              "底部停靠區",
		"zone.hidden":              "已隱藏",
		"dock.drop_here":           "⇥ 拖放面板至此 → ",
		"explorer.filter":          "篩選連線…",
		"filer.filter":             "篩選檔案…",
		"filer.col_name":           "名稱",
		"filer.col_size":           "大小",
		"outline.filter":           "篩選大綱…",
		"outline.no_session":       "尚無活動連線",
		"outline.empty":            "尚無大綱記錄",
		"peers.empty":              "尚無已連線的遠端節點",
		"tunnels.chain_title":      "通道代理與多級轉發鏈",
		"tunnels.new_relay":        "+ 新增轉發",
		"tunnels.no_relays":        "支援任意協定 URI ↔ URI 互轉（序列埠↔TCP、UDP↔TCP、SSH 跳板）或已開分頁互轉。",
		"tunnels.tab_bridge_title": "已開啟分頁即時互轉 (Tab ↔ Tab)",
		"tunnels.bridge_tabs_btn":  "建立分頁互轉",
		"tunnels.ssh_title":        "SSH 連接埠轉發 (-L / -R / -D)",
		"tunnels.tftp_title":       "內建 TFTP 伺服器",
		"tunnels.start":            "啟動",
		"tunnels.stop":             "停止",
		"tunnels.pause":            "暫停",
		"tunnels.resume":           "繼續",
		"status.panels":            "面板配置",
		"status.remote_mode":       "直連模式",
		"status.local_mode":        "本機行編",
		"status.sync_off":          "同步: 關",
		"status.sync_ch":           "同步: 頻道 ",
		"status.lock":              "鎖定",
		"conn.title":               "新增多協定連線工作階段",
		"conn.subtitle":            "支援 SSH、SFTP、FTP/FTPS、TFTP、序列埠 UART、Telnet、WebSocket、Unix 與 Raw TCP/UDP。",
		"conn.tab_basic":           "基本連線參數",
		"conn.tab_framing":         "分幀拆包與 CRC",
		"conn.tab_proxy":           "跳板代理與 TLS",
		"conn.driver":              "協定驅動",
		"conn.scheme":              "URI 協定模式",
		"conn.init_view":           "初始檢視模式",
		"conn.display_name":        "連線顯示名稱（選填）",
		"conn.save_vault":          "儲存至連線管理加密庫",
		"conn.cancel":              "取消",
		"conn.connect":             "立即連線",
		"conn.close":               "關閉",
		"relay.dialog_title":       "多協定通道、鏈式代理與連接埠轉發工作台",
		"relay.dialog_sub":         "支援 SOCKS5/HTTP 雙棧代理、多節點負載均衡與主備容災轉發、多級跳板轉發鏈及跨協定流橋接。",
		"relay.mode_uri":           "URI ↔ URI 獨立協定互轉",
		"relay.mode_tabs":          "已開啟分頁 ↔ 分頁即時橋接",
		"relay.start_btn":          "啟動跨協定橋接",
		"relay.start_tab_bridge":   "啟動分頁即時互轉",
		"lock.title":               "工作台已鎖定 (AES-256-GCM 加密保護)",
		"lock.unlock_btn":          "解鎖 / 啟用加密庫",
	},
	"ja": {
		"app.window_title":         "myterm — マルチプロトコル端末 & パケット転送ワークベンチ",
		"app.ready":                "準備完了",
		"shell.local_default":      "ローカルシェル",
		"menu.app_button":          "アプリメニュー",
		"menu.session":             "セッション",
		"menu.view":                "表示",
		"menu.panels":              "パネル",
		"menu.tools":               "ツール",
		"menu.language":            "表示言語 (Language)",
		"menu.new_conn":            "新規プロトコル接続…",
		"menu.new_shell":           "新規ローカルシェル",
		"menu.tunnel_chain":        "トンネル & チェーン転送…",
		"menu.saved_bookmarks":     "保存済みブックマーク",
		"menu.save_vault":          "エディタ / 設定保管庫を保存",
		"menu.close_tab":           "現在のタブを閉じる",
		"menu.close_others":        "他のタブを閉じる",
		"menu.quit":                "myterm を終了",
		"menu.cmd_palette":         "コマンドパレット…",
		"menu.find":                "セッション内を検索…",
		"menu.local_composer":      "ローカルコマンド入力バー",
		"menu.compact_header":      "メニューをタブバーに統合 (1行ヘッダー)",
		"menu.show_top_bar":        "トップメニューバーを表示",
		"menu.focus_mode":          "集中モード",
		"menu.theme":               "統合カラーテーマ",
		"menu.reset_layout":        "パネル配置をリセット",
		"header.tunnels":           "トンネル転送",
		"header.focus":             "集中モード",
		"panel.explorer":           "接続管理",
		"panel.filer":              "ファイラー",
		"panel.outline":            "アウトライン",
		"panel.quickbar":           "クイックマクロ",
		"panel.tunnels":            "トンネル転送",
		"panel.peers":              "接続ピア",
		"panel.host":               "ホスト情報",
		"menu.host_info":           "ホスト状態モニター (ディスク/NW)",
		"filer.show_hidden":        "隠しファイルを表示 (.*)",
		"filer.hide_hidden":        "隠しファイルを非表示 (.*)",
		"explorer.connect_vfs":     "リモートVFSを開く",
		"peers.unsupported":        "ピア一覧はリスナーセッション専用です。",
		"host.auto":                "自動更新",
		"host.refresh":             "ホスト情報を更新",
		"host.probe_err":           "ホスト情報取得エラー",
		"host.loading":             "ホストのCPU・メモリ・ディスク容量・ネットワーク情報を取得中…",
		"host.unsupported_title":   "ホストOS監視対象外のプロトコル",
		"host.unsupported_sub":     "ディスク容量やネットワーク情報は SSH およびローカルシェルで利用可能です。",
		"host.sec_system":          "システム & カーネル",
		"host.sec_resources":       "CPU & メモリ",
		"host.sec_disks":           "ディスク容量",
		"host.sec_network":         "ネットワークインターフェース",
		"host.hostname":            "ホスト名",
		"host.endpoint":            "接続先",
		"host.os":                  "OS",
		"host.kernel":              "カーネル",
		"host.uptime":              "稼働時間",
		"host.load":                "負荷平均",
		"host.ram":                 "メモリ",
		"host.free":                "空き",
		"host.no_disks":            "マウント済みディスクが見つかりません",
		"host.no_nets":             "有効なネットワークIFが見つかりません",
		"host.updated":             "更新時刻",
		"history.tooltip":          "コマンド履歴 (↑/↓キーまたはクリックで補完)",
		"history.empty":            "コマンド履歴はありません",
		"history.clear":            "コマンド履歴をクリア",
		"history.suggest_label":    "履歴候補:",
		"history.click_complete":   "クリックでコマンド補完",
		"zone.left_top":            "左上",
		"zone.left_bottom":         "左下",
		"zone.right_top":           "右上",
		"zone.right_bottom":        "右下",
		"zone.bottom":              "下部ドック",
		"zone.hidden":              "非表示",
		"tunnels.chain_title":      "トンネル & 多段転送チェーン",
		"tunnels.new_relay":        "+ 新規中継",
		"tunnels.no_relays":        "任意の URI ↔ URI（シリアル↔TCP、UDP↔TCP、SSH 踏み台）または開いているタブ間を双方向中継します。",
		"tunnels.tab_bridge_title": "開いているタブ間のライブ中継 (Tab ↔ Tab)",
		"tunnels.bridge_tabs_btn":  "タブ間ブリッジ開始",
		"tunnels.ssh_title":        "SSH ポート転送 (-L / -R / -D)",
		"tunnels.tftp_title":       "内蔵 TFTP サーバー",
		"tunnels.start":            "開始",
		"tunnels.stop":             "停止",
		"tunnels.pause":            "一時停止",
		"tunnels.resume":           "再開",
		"status.panels":            "パネル",
		"status.remote_mode":       "リモート",
		"status.local_mode":        "ローカル行入力",
		"status.sync_off":          "同期: オフ",
		"status.sync_ch":           "同期: Ch ",
		"status.lock":              "ロック",
		"conn.title":               "新規マルチプロトコル接続",
		"conn.subtitle":            "SSH、SFTP、FTP/FTPS、TFTP、シリアル/UART、Telnet、WebSocket、Unix、Raw TCP/UDP に対応。",
		"conn.tab_basic":           "基本接続",
		"conn.tab_framing":         "フレーム分割 & CRC",
		"conn.tab_proxy":           "踏み台 & TLS",
		"conn.driver":              "プロトコルドライバ",
		"conn.scheme":              "URI スキーム",
		"conn.init_view":           "初期ビュー",
		"conn.display_name":        "表示名（任意）",
		"conn.save_vault":          "エクスプローラー保管庫に保存",
		"conn.cancel":              "キャンセル",
		"conn.connect":             "接続する",
		"conn.close":               "閉じる",
		"relay.dialog_title":       "マルチプロトコルトンネル & チェーン転送",
		"relay.dialog_sub":         "TCP、UDP、シリアル、WebSocket、Unix、SSH トンネル間で双方向・単方向ストリーム/パケットを中継します。",
		"relay.mode_uri":           "クロスプロトコルブリッジ",
		"relay.mode_tabs":          "タブ ↔ タブ ライブ中継",
		"relay.start_btn":          "ブリッジ開始",
		"relay.start_tab_bridge":   "タブ間中継を開始",
		"lock.title":               "ワークベンチはロックされています (AES-256-GCM)",
		"lock.unlock_btn":          "ロック解除 / 暗号化",
	},
})

// TranslateSchemaLabel localizes common dynamic driver/framer schema titles, groups, and field labels
// when rendering in Chinese or Japanese so dynamic forms match the active UI language seamlessly.
func TranslateSchemaLabel(lang, raw string) string {
	if lang == "en" || raw == "" {
		return raw
	}
	if lang == "zh-CN" || lang == "zh-TW" {
		if v, ok := zhSchemaTerms[raw]; ok {
			return v
		}
	}
	if lang == "ja" {
		if v, ok := jaSchemaTerms[raw]; ok {
			return v
		}
	}
	return raw
}

var zhSchemaTerms = map[string]string{
		"Network":                           "网络",
	"Connect Timeout":                   "连接超时",
	"Max Concurrent Peers":              "最大并发客户端数",
	"TCP NoDelay (Disable Nagle)":       "禁用 Nagle (TCP_NODELAY)",
	"TCP KeepAlive":                     "启用 TCP KeepAlive",
	"KeepAlive Interval":                "心跳保活间隔",
	"Read Buffer Bytes":                 "接收缓冲区大小",
	"Write Buffer Bytes":                "发送缓冲区大小",
	"Multicast Interface":               "组播绑定网卡",
	"Multicast TTL":                     "组播 TTL 跳数",
	"Multicast Loopback":                "组播本地回环",
	"WebSocket Request URL / Path":      "WebSocket 请求路径",
	"Subprotocols (Comma-Separated)":    "WebSocket 子协议",
	"Origin Header":                     "Origin 请求头",
	"Basic":                             "基础",
	"Authentication":                    "认证",
	"Security":                          "安全",
	"Socket":                            "套接字",
	"Multicast":                         "组播",
	"Server":                            "服务端",
	"Framing":                           "分帧",
	"Checksum / CRC":                    "校验 / CRC",
	"Serial / UART":                     "串口参数",
	"SSH & SFTP Configuration":          "SSH / SFTP 连接参数",
	"SFTP Remote Filesystem":            "SFTP 远程文件系统参数",
	"FTP / FTPS Configuration":          "FTP / FTPS 连接参数",
	"TFTP Client Configuration":         "TFTP 客户端参数",
	"Serial / UART Configuration":       "串口 / UART 硬件参数",
	"Telnet Configuration":              "Telnet 连接参数",
	"WebSocket Configuration":           "WebSocket 连接参数",
	"Unix Domain Socket Configuration":  "Unix 域套接字参数",
	"Raw TCP Client / Server":           "Raw TCP 客户端 / 服务端监听",
	"Raw UDP / Multicast / Listen":      "Raw UDP 单播 / 组播 / 服务端监听",
	"Pluggable Frame Splitter & CRC":    "可插拔分帧拆包与 CRC 自动校验",
	"Host":                              "主机地址",
	"Remote Host":                       "远端主机地址",
	"FTP Server Host":                   "FTP 服务器地址",
	"TFTP Server Host":                  "TFTP 服务器地址",
	"SSH Host":                          "SSH 主机地址",
	"Bind / Remote Host":                "绑定或远端地址",
	"Port":                              "端口",
	"Username":                          "用户名",
	"Password":                          "密码",
	"Auth Method":                       "认证方式",
	"Private Key Path":                  "私钥文件路径",
	"Private Key Passphrase":            "私钥口令",
	"TLS Security Mode":                 "TLS 加密模式",
	"Initial Directory":                 "初始远程目录",
	"Serial Device / COM Port":          "串口设备路径 / COM 口",
	"Device Path":                       "设备路径",
	"Socket File Path":                  "Unix 套接字文件路径",
	"Baud Rate":                         "波特率",
	"Data Bits":                         "数据位",
	"Parity":                            "奇偶校验位",
	"Stop Bits":                         "停止位",
	"Hardware / Software Flow Control":  "硬件 / 软件流控",
	"Framer Mode":                       "断帧拆包模式",
	"Idle Silence Timeout":              "空闲超时断帧阈值",
	"Delimiter Bytes (Hex or Escaped)":  "定界符字节 (Hex 或转义符)",
	"Strip Delimiter on RX":             "接收时剥离定界符",
	"Fixed Frame Length (Bytes)":        "固定帧字节长度",
	"Length Field Byte Offset":          "长度字段起始偏移",
	"Length Field Size (Bytes)":         "长度字段字节宽度",
	"Length Field Endianness":           "长度字段大小端字节序",
	"Length Adjustment (Bytes)":         "长度修正偏移量",
	"CRC / Checksum Algorithm":          "CRC / 校验算法",
	"Byte Endianness":                   "校验字大小端序",
	"Auto-Append Checksum on TX":        "发送时自动追加校验码",
	"Verify Checksum on RX":             "接收时自动校验 CRC",
	"Strip Checksum Bytes After Verify": "校验后剥离尾部 CRC 字节",
}

var jaSchemaTerms = map[string]string{
	"Basic":          "基本",
	"Authentication": "認証",
	"Security":       "セキュリティ",
	"Framing":        "フレーミング",
	"Checksum / CRC": "チェックサム / CRC",
	"Host":           "ホスト",
	"Port":           "ポート",
	"Username":       "ユーザー名",
	"Password":       "パスワード",
	"Baud Rate":      "ボーレート",
	"Framer Mode":    "フレーム分割方式",
}

// normalizeBCP47Tag normalizes POSIX/BCP-47 locale strings (such as "zh_CN.UTF-8" or "zh-Hans")
// into clean hyphenated BCP-47 tags without external locale dependencies.
func normalizeBCP47Tag(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if idx := strings.IndexAny(s, ".@"); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Trim(s, "-")
	if strings.EqualFold(s, "C") || strings.EqualFold(s, "POSIX") {
		return "en"
	}
	return s
}

func matchSupportedBCP47Tag(norm string, supported []string) string {
	low := strings.ToLower(strings.TrimSpace(norm))
	if low == "" {
		return ""
	}
	for _, sup := range supported {
		if strings.EqualFold(sup, low) {
			return sup
		}
	}
	switch {
	case strings.Contains(low, "hant") || strings.Contains(low, "tw") || strings.Contains(low, "hk") || strings.Contains(low, "mo"):
		return "zh-TW"
	case strings.Contains(low, "hans") || strings.HasPrefix(low, "zh"):
		return "zh-CN"
	case strings.HasPrefix(low, "ja"):
		return "ja"
	case strings.HasPrefix(low, "en"):
		return "en"
	}
	return ""
}
