// SPDX-License-Identifier: MIT AND LicenseRef-MITNC-1.0

/**
 * @file i18n_v148.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) and diagnostic formatter for `myterm v1.48.0`:
 *        Standardized `MyDesk` (`MRDP-*`) and Public NAT Relay (`MRLY-*`) protocol status code titles and
 *        actionable troubleshooting hints.
 * @ingroup workbench
 */
package workbench

import (
	"errors"
	"strings"

	"myterm/pkg/mydesk"
)

func init() {
	mergeV148 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV148("en", map[string]string{
		"mydesk.err_card_title":          "MyDesk Connection Failed",
		"mydesk.fix_prefix":              "Troubleshooting: ",
		"mydesk.cancel_conn_btn":         "Cancel",
		"mydesk.cancelled_reason":        "[MRDP-400] Connection attempt cancelled by user",
		"mydesk.status.MRDP-100.title":   "Establishing Network Transport",
		"mydesk.status.MRDP-100.hint":    "Probing LAN UDP broadcast or dialing target endpoint...",
		"mydesk.status.MRDP-101.title":   "Performing E2EE Mutual Handshake",
		"mydesk.status.MRDP-101.hint":    "Verifying X25519 key exchange and HMAC-SHA256 access password proof...",
		"mydesk.status.MRDP-102.title":   "Password Verified - Waiting for Remote Host Approval",
		"mydesk.status.MRDP-102.hint":    "Click Allow Control or View Only on the remote computer within 30s (or uncheck Require Local Approval on the host for unattended access).",
		"mydesk.status.MRDP-400.title":   "Invalid Target Address or URI",
		"mydesk.status.MRDP-400.hint":    "Enter a valid IPv4/IPv6 host (e.g. 172.20.5.150:21119), a 9-digit Device ID (e.g. 842-195-637), or a full mydesk:// URI.",
		"mydesk.status.MRDP-401.title":   "Access Password Authentication Failed",
		"mydesk.status.MRDP-401.hint":    "Verify the 10-character case-sensitive Access Password shown in the remote MyDesk panel and confirm it was not regenerated.",
		"mydesk.status.MRDP-403.title":   "Connection Rejected by Remote Operator",
		"mydesk.status.MRDP-403.hint":    "The operator at the remote host clicked Reject. Confirm with the remote user or disable Require Local Approval on the host.",
		"mydesk.status.MRDP-404.title":   "Device ID Not Found on Local LAN",
		"mydesk.status.MRDP-404.hint":    "No host answered UDP LAN discovery and no Public Relay is configured. Configure a Relay Server (port 21118) or connect directly via IP:21119.",
		"mydesk.status.MRDP-408.title":   "Remote Host Approval Timed Out (30s)",
		"mydesk.status.MRDP-408.hint":    "Password verification succeeded, but nobody clicked Approve on the remote host within 30s. For unattended access, uncheck Require Local Approval on the host.",
		"mydesk.status.MRDP-409.title":   "Remote Host Busy (Single-Viewer Exclusive Mode)",
		"mydesk.status.MRDP-409.hint":    "Another viewer is already connected to the remote host. Enable Allow Multiple Simultaneous Viewers on the host or disconnect the active viewer.",
		"mydesk.status.MRDP-422.title":   "Remote Device ID Mismatch Blocked",
		"mydesk.status.MRDP-422.hint":    "The host at this address reported a different Device ID than requested. Verify the target IP address and 9-digit Device ID.",
		"mydesk.status.MRDP-426.title":   "Incompatible Protocol on Target Port",
		"mydesk.status.MRDP-426.hint":    "Target port did not answer with MRDP v1. Ensure direct connections use Host port 21119 (not Relay port 21118 or SSH port 22).",
		"mydesk.status.MRDP-429.title":   "Too Many Failed Password Attempts (30s Cooldown)",
		"mydesk.status.MRDP-429.hint":    "Anti-brute-force protection temporarily blocked new attempts from your IP. Wait 30 seconds and verify the correct Access Password.",
		"mydesk.status.MRDP-502.title":   "Connection Refused by Remote Host",
		"mydesk.status.MRDP-502.hint":    "Target IP is reachable, but MyDesk Host service is not listening. Click Start Server on the remote myterm MyDesk panel and allow TCP/UDP 21119 in firewall.",
		"mydesk.status.MRDP-503.title":   "Remote Network Unreachable or Connection Reset",
		"mydesk.status.MRDP-503.hint":    "Check IP routing, subnet/VPN connectivity, and ensure no intermediate firewall reset the socket during handshake.",
		"mydesk.status.MRDP-504.title":   "Connection or Handshake Timed Out",
		"mydesk.status.MRDP-504.hint":    "No response from target host. Verify the IP address is online, reachable on your LAN/VPN, and firewall allows inbound TCP/UDP port 21119.",
		"mydesk.status.MRLY-401.title":   "Public Relay Auth Token Rejected",
		"mydesk.status.MRLY-401.hint":    "Relay Server Auth Token does not match. Ensure viewer and host configure the exact token required by the Relay Hub.",
		"mydesk.status.MRLY-404.title":   "Target Device Offline on Relay Server",
		"mydesk.status.MRLY-404.hint":    "Target 9-digit Device ID is not registered on this Relay Hub. Confirm the remote host started MyDesk with the same Relay address (port 21118).",
		"mydesk.status.MRLY-502.title":   "Public Relay Server Unreachable",
		"mydesk.status.MRLY-502.hint":    "Cannot connect to the configured Relay Hub. Verify the Relay IP/domain, TCP/UDP port 21118, and server firewall rules.",
		"mydesk.status.MRLY-504.title":   "Relay Wake Timed Out Waiting for Host",
		"mydesk.status.MRLY-504.hint":    "Relay notified the remote host, but the host did not open a data tunnel within 8s. Check outbound network access on the remote host.",
		"mydesk.status.MRDP-410.title":   "Session Closed by Remote Host",
		"mydesk.status.MRDP-410.hint":    "The remote host or operator gracefully ended the active remote desktop session. Click Reconnect whenever you wish to start a new session.",
		"mydesk.status.MRDP-501.title":   "Target Host DNS Resolution Failed",
		"mydesk.status.MRDP-501.hint":    "Could not resolve the target hostname. Check the domain spelling, local DNS/VPN resolver settings, or connect using the host IPv4/IPv6 address directly.",
		"mydesk.status.MRDP-507.title":   "Encrypted Stream AEAD Integrity Failure",
		"mydesk.status.MRDP-507.hint":    "ChaCha20-Poly1305 record authentication failed mid-stream (corrupted frame or active MITM interference). Reconnect over a trusted path or inspect Protocol Log (-vv).",
		"mydesk.status.MRDP-508.title":   "Session Keepalive Heartbeat Timed Out",
		"mydesk.status.MRDP-508.hint":    "The encrypted session stopped receiving frames or heartbeat replies for over 4.5s. Check Wi-Fi/VPN stability or whether the remote computer went to sleep.",
		"mydesk.status.MRLY-400.title":   "Malformed Public Relay Request",
		"mydesk.status.MRLY-400.hint":    "The Relay Hub rejected the request framing or Device ID format. Verify the 9-digit Device ID and ensure both endpoints run compatible MyDesk versions.",
		"mydesk.status.MRLY-403.title":   "Relay Feature Disabled by Server Policy",
		"mydesk.status.MRLY-403.hint":    "Public raw TCP/UDP port penetration is disabled on this Relay Hub (--no-port-tunnels). Enable port tunnels on mydeskd or use standard Device-ID remote control.",
		"mydesk.status.MRLY-409.title":   "Device ID Conflict on Relay Server",
		"mydesk.status.MRLY-409.hint":    "This 9-digit Device ID is actively registered or Ed25519-key-pinned to another host on the Relay Hub. Generate or assign a distinct Device ID on the conflicting host.",
		"mydesk.status.MRLY-410.title":   "Relay Rendezvous Session Expired",
		"mydesk.status.MRLY-410.hint":    "The temporary rendezvous session expired or was cancelled before tunnel pairing finished. Click Reconnect to initiate a fresh relay wake cycle.",
		"mydesk.status.MRLY-426.title":   "Incompatible Protocol on Relay Port",
		"mydesk.status.MRLY-426.hint":    "The configured Relay address is not speaking MRLY v1 (for example, pointing to Direct Host port 21119, SSH, or HTTPS instead of Relay port 21118).",
		"mydesk.status.MRLY-501.title":   "Public Relay DNS Resolution Failed",
		"mydesk.status.MRLY-501.hint":    "Could not resolve the Relay Server domain name. Verify the Relay hostname spelling and local DNS connectivity, or enter the Relay IP:21118 directly.",
		"mydesk.status.MRLY-503.title":   "Public Relay Server at Maximum Session Capacity",
		"mydesk.status.MRLY-503.hint":    "The Relay Hub reached its configured --max-sessions limit. Retry after active sessions close, raise --max-sessions on mydeskd, or enable UDP P2P direct mode.",
		"desk.debug_off":                 "Debug: OFF",
		"desk.debug_tip":                 "Cycle ssh -v style protocol debug trace verbosity (OFF -> -v -> -vv -> -vvv)",
		"mydesk.diag_retry_btn":          "Diagnose (-v)",
		"mydesk.diag_retry_tip":          "Enable ssh -v protocol trace console and retry connection with step-by-step diagnostics",
		"desk.mydesk_proto_log_title":    "Live MyDesk Protocol Handshake & Diagnostic Log (MRDP / MRLY)",
		"mydesk.mac_perm_ready_badge":    "macOS Screen Recording & Accessibility Ready",
		"mydesk.mac_perm_both_missing":   "macOS Screen Recording & Accessibility inactive: other apps' windows are hidden and remote input is blocked.",
		"mydesk.mac_perm_screen_missing": "macOS Screen Recording inactive: remote viewer only sees wallpaper & myterm window (other windows redacted).",
		"mydesk.mac_perm_access_missing": "macOS Accessibility inactive: remote mouse, scroll & keyboard events are blocked by macOS TCC.",
		"mydesk.mac_perm_stale_hint":     "If System Settings already shows ON after an update, click 'Reset TCC Cache', toggle ON again, and click 'Relaunch myterm'.",
		"mydesk.mac_btn_open_screen":     "Screen Recording Settings",
		"mydesk.mac_btn_open_access":     "Accessibility Settings",
		"mydesk.mac_btn_reset_tcc":       "Reset TCC Cache",
		"mydesk.mac_btn_relaunch":        "Relaunch myterm",
		"mydesk.mac_tcc_reset_ok":        "Cleared stale macOS TCC signature cache; re-enable switches in System Settings and click Relaunch",
		"desk.mac_hud_both_denied":       "Remote Mac lacks active Screen Recording & Accessibility: other app windows are hidden and mouse/keyboard control is blocked.",
		"desk.mac_hud_screen_denied":     "Remote Mac lacks active Screen Recording permission: macOS hides all windows except wallpaper and myterm until granted & relaunched.",
		"desk.mac_hud_access_denied":     "Remote Mac lacks active Accessibility permission: remote mouse and keyboard control is blocked by macOS TCC.",
		"desk.mac_btn_remote_prompt":     "Open Settings on Mac",
		"desk.mac_btn_remote_reset_tcc":  "Reset Stale TCC on Mac",
		"desk.mac_remote_req_sent":       "Sent macOS TCC permission action to remote Mac host",
	})

	mergeV148("zh-CN", map[string]string{
		"mydesk.err_card_title":          "MyDesk 远程连接失败",
		"mydesk.fix_prefix":              "排查建议：",
		"mydesk.cancel_conn_btn":         "取消连接",
		"mydesk.cancelled_reason":        "[MRDP-400] 用户已手动取消本次连接",
		"mydesk.status.MRDP-100.title":   "正在建立网络传输通道",
		"mydesk.status.MRDP-100.hint":    "正在探测局域网 UDP 广播或连接目标主机端口...",
		"mydesk.status.MRDP-101.title":   "正在执行端到端加密握手",
		"mydesk.status.MRDP-101.hint":    "传输层已连通，正在校验 X25519 密钥交换与访问密码证明...",
		"mydesk.status.MRDP-102.title":   "密码验证已通过，正在等待被控端点击“允许连接”",
		"mydesk.status.MRDP-102.hint":    "请在远端电脑的 myterm MyDesk 面板顶部点击“允许控制”或“仅观看”（30 秒内有效）；如需无人值守直连，可在被控端取消勾选“新连接需本机弹窗确认”。",
		"mydesk.status.MRDP-400.title":   "目标地址或连接参数格式无效",
		"mydesk.status.MRDP-400.hint":    "请输入正确的 IPv4/IPv6 地址（如 172.20.5.150:21119）、9 位设备 ID（如 842-195-637）或完整 mydesk:// 链接。",
		"mydesk.status.MRDP-401.title":   "访问密码验证失败（密码错误或为空）",
		"mydesk.status.MRDP-401.hint":    "请核对被控端 MyDesk 面板中的 10 位访问密码（区分大小写，并确认被控端未重新生成新密码）。",
		"mydesk.status.MRDP-403.title":   "连接已被远端被控用户拒绝",
		"mydesk.status.MRDP-403.hint":    "被控端操作员点击了“拒绝”；请与对方确认后重试，或在被控端取消勾选“新连接需本机弹窗确认”。",
		"mydesk.status.MRDP-404.title":   "局域网内未找到该设备 ID（且未配置公网中继）",
		"mydesk.status.MRDP-404.hint":    "当前子网 UDP 广播未发现该 9 位设备 ID；若跨网段/跨公网远控，请配置公网中继地址（端口 21118）或改用 IP:21119 直连。",
		"mydesk.status.MRDP-408.title":   "等待被控端点击同意超时（30 秒未响应）",
		"mydesk.status.MRDP-408.hint":    "访问密码已验证通过，但被控端 30 秒内无人点击确认按钮；如需无人值守免确认直连，请在被控端取消勾选“新连接需本机弹窗确认”。",
		"mydesk.status.MRDP-409.title":   "被控端正忙（已开启单连接独占保护）",
		"mydesk.status.MRDP-409.hint":    "被控端当前已有其他控制端在线且禁止多连接；请在被控端勾选“允许多个控制端同时连接”或先断开现有会话。",
		"mydesk.status.MRDP-422.title":   "远端设备 ID 校验不匹配（已阻断欺骗连接）",
		"mydesk.status.MRDP-422.hint":    "目标主机返回的真实设备 ID 与您请求的不一致，请核对目标 IP 地址或 9 位设备 ID。",
		"mydesk.status.MRDP-426.title":   "目标端口协议不匹配（非 MyDesk 直连端口）",
		"mydesk.status.MRDP-426.hint":    "目标端口未返回 MRDP v1 握手头；直连请确认使用被控端端口 21119（切勿误连中继端口 21118 或 SSH 22 端口）。",
		"mydesk.status.MRDP-429.title":   "密码连续错误次数过多（30 秒防爆破冷却中）",
		"mydesk.status.MRDP-429.hint":    "被控端已临时限制当前 IP 的鉴权请求，请等待 30 秒冷却结束后输入正确密码重连。",
		"mydesk.status.MRDP-502.title":   "连接被远端主机拒绝（服务未启动或端口未监听）",
		"mydesk.status.MRDP-502.hint":    "目标 IP 网络可达，但端口未监听；请在被控端 myterm 的 MyDesk 面板点击“启动服务”，并确认监听网卡及防火墙已放行 TCP/UDP 21119。",
		"mydesk.status.MRDP-503.title":   "目标网络不可达或握手途中连接被重置",
		"mydesk.status.MRDP-503.hint":    "请检查本机到目标 IP 的网段路由/VPN 连通性，并排查防火墙或安全软件是否拦截并重置了连接。",
		"mydesk.status.MRDP-504.title":   "连接或握手响应超时",
		"mydesk.status.MRDP-504.hint":    "未收到远端主机任何响应；请确认目标 IP 在线、子网/VPN 路由可达，且被控端系统防火墙已放行入站 TCP/UDP 21119 端口。",
		"mydesk.status.MRLY-401.title":   "公网中继服务器认证令牌（Token）错误",
		"mydesk.status.MRLY-401.hint":    "中继 Token 校验未通过，请确保控制端与被控端填写的中继令牌与中继服务端完全一致。",
		"mydesk.status.MRLY-404.title":   "目标设备当前未在中继服务器上线",
		"mydesk.status.MRLY-404.hint":    "该 9 位设备 ID 未注册到当前中继；请确认被控端已启动 MyDesk 服务、配置了同一中继地址（端口 21118）且状态显示“中继在线”。",
		"mydesk.status.MRLY-502.title":   "无法连接公网中继服务器",
		"mydesk.status.MRLY-502.hint":    "中继服务器连接失败，请检查中继服务器 IP/域名、端口（默认 21118）是否已启动且云安全组已放行。",
		"mydesk.status.MRLY-504.title":   "中继唤醒被控端建立隧道超时",
		"mydesk.status.MRLY-504.hint":    "中继已下发唤醒指令，但被控端 8 秒内未回连数据通道；请检查被控端网络稳定性及出站防火墙策略。",
		"mydesk.status.MRDP-410.title":   "被控端已主动结束本次远程会话",
		"mydesk.status.MRDP-410.hint":    "远端主机服务已停止或操作员主动断开了当前连接；如需继续远控，请确认被控端在线后点击“重新连接”。",
		"mydesk.status.MRDP-501.title":   "目标主机域名 DNS 解析失败",
		"mydesk.status.MRDP-501.hint":    "无法解析目标主机域名，请检查域名拼写、本机 DNS / VPN 解析配置，或直接使用 IPv4/IPv6 地址连接。",
		"mydesk.status.MRDP-507.title":   "加密数据流 AEAD 完整性校验失败",
		"mydesk.status.MRDP-507.hint":    "ChaCha20-Poly1305 帧认证标签不匹配或记录长度异常（链路字节损坏或中间设备干扰），请点击重连并开启 Debug (-vv) 查看帧级诊断。",
		"mydesk.status.MRDP-508.title":   "加密会话心跳保活超时（远端连接中断）",
		"mydesk.status.MRDP-508.hint":    "连续 4.5 秒未收到远端画面帧或心跳响应；请检查网络/VPN 是否闪断，或远端电脑是否进入休眠/断网状态。",
		"mydesk.status.MRLY-400.title":   "公网中继握手请求格式无效",
		"mydesk.status.MRLY-400.hint":    "中继服务器拒绝了请求报文或设备 ID 格式；请核对 9 位设备 ID，并确保两端与 mydeskd 版本兼容。",
		"mydesk.status.MRLY-403.title":   "中继服务器策略已禁用端口穿透功能",
		"mydesk.status.MRLY-403.hint":    "当前中继启用了 --no-port-tunnels 策略；请在 mydeskd 服务端开启端口穿透，或改用标准设备 ID 远控模式。",
		"mydesk.status.MRLY-409.title":   "设备 ID 在中继服务器上存在冲突或密钥已绑定",
		"mydesk.status.MRLY-409.hint":    "该 9 位设备 ID 当前已被另一台在线主机占用或绑定了不同的 Ed25519 主机密钥；请为冲突主机更换独立设备 ID。",
		"mydesk.status.MRLY-410.title":   "中继配对会话已过期或已取消",
		"mydesk.status.MRLY-410.hint":    "临时中继唤醒会话号在数据通道配对完成前已失效；请直接点击“重新连接”发起新一轮唤醒握手。",
		"mydesk.status.MRLY-426.title":   "中继服务器端口协议不匹配（非 MRLY v1 端口）",
		"mydesk.status.MRLY-426.hint":    "当前填写的中继地址未运行 MRLY v1 中继协议（例如误填了被控端直连端口 21119、SSH 或 HTTPS 端口）；中继默认端口为 21118。",
		"mydesk.status.MRLY-501.title":   "公网中继服务器域名 DNS 解析失败",
		"mydesk.status.MRLY-501.hint":    "无法解析中继服务器域名；请核对中继域名拼写与本机 DNS 连通性，或直接填写中继服务器 IP:21118。",
		"mydesk.status.MRLY-503.title":   "公网中继服务器并发会话数已达上限",
		"mydesk.status.MRLY-503.hint":    "中继服务端已达到 --max-sessions 并发限制；请等待空闲会话释放、调大 mydeskd 的 --max-sessions，或启用 UDP P2P 直连。",
		"desk.debug_off":                 "调试: 关",
		"desk.debug_tip":                 "切换 ssh -v 风格协议诊断日志级别（关闭 -> -v -> -vv -> -vvv）",
		"mydesk.diag_retry_btn":          "诊断重连 (-v)",
		"mydesk.diag_retry_tip":          "自动展开底部协议日志台并开启 ssh -v 级详细状态机诊断重新连接",
		"desk.mydesk_proto_log_title":    "MyDesk 实时协议握手与状态机诊断日志 (MRDP / MRLY)",
		"mydesk.mac_perm_ready_badge":    "macOS 录屏与辅助功能权限已就绪",
		"mydesk.mac_perm_both_missing":   "macOS 录屏与辅助功能权限未生效：远端仅能看见壁纸与 myterm 自身窗口，且无法远程操控键鼠。",
		"mydesk.mac_perm_screen_missing": "macOS 录屏权限未生效：系统已隐藏除壁纸与 myterm 自身窗口以外的所有其他应用窗口。",
		"mydesk.mac_perm_access_missing": "macOS 辅助功能权限未生效：远程鼠标、滚轮与键盘控制已被系统 TCC 拦截。",
		"mydesk.mac_perm_stale_hint":     "若系统设置中开关已显示开启仍无效（多为版本更新后旧签名缓存失效或未重启），请点击“重置权限缓存”，重新勾选后点击“重启应用生效”。",
		"mydesk.mac_btn_open_screen":     "打开录屏设置",
		"mydesk.mac_btn_open_access":     "打开辅助功能",
		"mydesk.mac_btn_reset_tcc":       "重置权限缓存",
		"mydesk.mac_btn_relaunch":        "重启应用生效",
		"mydesk.mac_tcc_reset_ok":        "已重置 macOS 旧签名权限缓存，请在弹出的系统设置中重新开启权限并点击“重启应用生效”",
		"desk.mac_hud_both_denied":       "远端 Mac 录屏与辅助功能权限未生效：其他应用窗口已被系统隐藏且无法操控键鼠（如设置已开启，请在远端重置权限缓存并重启 myterm）。",
		"desk.mac_hud_screen_denied":     "远端 Mac 录屏权限未生效：macOS 已隐藏除壁纸与 myterm 自身窗口以外的其他窗口，需在远端授权并重启应用。",
		"desk.mac_hud_access_denied":     "远端 Mac 辅助功能权限未生效：远程鼠标与键盘输入被 macOS TCC 拦截，需在远端开启辅助功能（若已开启请重置缓存并重启）。",
		"desk.mac_btn_remote_prompt":     "在远端打开权限设置",
		"desk.mac_btn_remote_reset_tcc":  "重置远端失效权限缓存",
		"desk.mac_remote_req_sent":       "已向远端 Mac 发送系统权限设置与缓存自愈指令",
	})

	mergeV148("zh-TW", map[string]string{
		"mydesk.err_card_title":          "MyDesk 遠端連線失敗",
		"mydesk.fix_prefix":              "排查建議：",
		"mydesk.cancel_conn_btn":         "取消連線",
		"mydesk.cancelled_reason":        "[MRDP-400] 使用者已手動取消本次連線",
		"mydesk.status.MRDP-100.title":   "正在建立網路傳輸通道",
		"mydesk.status.MRDP-100.hint":    "正在探測區域網路 UDP 廣播或連線目標主機連接埠...",
		"mydesk.status.MRDP-101.title":   "正在執行端對端加密交握",
		"mydesk.status.MRDP-101.hint":    "傳輸層已連通，正在驗證 X25519 金鑰交換與存取密碼證明...",
		"mydesk.status.MRDP-102.title":   "密碼驗證已通過，等待被控端點擊「允許連線」",
		"mydesk.status.MRDP-102.hint":    "請在遠端電腦的 myterm MyDesk 面板點擊「允許控制」或「僅觀看」（30 秒內有效）；如需無人值守直連，可在被控端取消勾選「新連線需本機確認」。",
		"mydesk.status.MRDP-400.title":   "目標位址或連線參數格式無效",
		"mydesk.status.MRDP-400.hint":    "請輸入正確的 IPv4/IPv6 位址（如 172.20.5.150:21119）、9 位設備 ID（如 842-195-637）或完整 mydesk:// 連結。",
		"mydesk.status.MRDP-401.title":   "存取密碼驗證失敗（密碼錯誤或為空）",
		"mydesk.status.MRDP-401.hint":    "請核對被控端 MyDesk 面板中的 10 位存取密碼（區分大小寫，並確認密碼未被重新產生）。",
		"mydesk.status.MRDP-403.title":   "連線已被遠端被控使用者拒絕",
		"mydesk.status.MRDP-403.hint":    "被控端操作員點擊了「拒絕」；請與對方確認後重試，或在被控端關閉「新連線需本機確認」。",
		"mydesk.status.MRDP-404.title":   "區域網路內找不到該設備 ID（且未設定公網中繼）",
		"mydesk.status.MRDP-404.hint":    "目前子網路 UDP 廣播未發現該 9 位設備 ID；跨網段連線請設定公網中繼位址（連接埠 21118）或改用 IP:21119 直連。",
		"mydesk.status.MRDP-408.title":   "等待被控端點擊同意逾時（30 秒未回應）",
		"mydesk.status.MRDP-408.hint":    "密碼已驗證通過，但被控端 30 秒內無人點擊確認；如需無人值守直連，請在被控端取消勾選「新連線需本機確認」。",
		"mydesk.status.MRDP-409.title":   "被控端忙碌中（單連線獨佔保護已開啟）",
		"mydesk.status.MRDP-409.hint":    "被控端目前已有其他控制端在線；請在被控端勾選「允許多個控制端同時連線」或先中斷現有工作階段。",
		"mydesk.status.MRDP-422.title":   "遠端設備 ID 驗證不符（已阻斷連線）",
		"mydesk.status.MRDP-422.hint":    "目標主機回報的設備 ID 與請求目標不一致，請核對目標 IP 位址或 9 位設備 ID。",
		"mydesk.status.MRDP-426.title":   "目標連接埠協定不符（非 MyDesk 直連服務）",
		"mydesk.status.MRDP-426.hint":    "目標連接埠未傳回 MRDP v1 交握標頭；直連請確認使用連接埠 21119（勿誤填中繼連接埠 21118 或 SSH 22）。",
		"mydesk.status.MRDP-429.title":   "密碼連續錯誤次數過多（30 秒防爆破冷卻中）",
		"mydesk.status.MRDP-429.hint":    "被控端已暫時限制目前 IP 的驗證請求，請等待 30 秒後輸入正確密碼重連。",
		"mydesk.status.MRDP-502.title":   "連線被遠端主機拒絕（服務未啟動或連接埠未監聽）",
		"mydesk.status.MRDP-502.hint":    "目標 IP 可達但連接埠未監聽；請在被控端點擊「啟動服務」，並確認防火牆已放行 TCP/UDP 21119。",
		"mydesk.status.MRDP-503.title":   "目標網路無法連線或交握連線被重設",
		"mydesk.status.MRDP-503.hint":    "請檢查目標 IP 路由/VPN 連通性，並確認防火牆未攔截或重設連線。",
		"mydesk.status.MRDP-504.title":   "連線或交握回應逾時",
		"mydesk.status.MRDP-504.hint":    "未收到遠端主機回應；請確認目標 IP 在線且被控端系統防火牆已放行入站 TCP/UDP 21119。",
		"mydesk.status.MRLY-401.title":   "公網中繼伺服器驗證權杖（Token）錯誤",
		"mydesk.status.MRLY-401.hint":    "中繼 Token 驗證未通過，請確認控制端與被控端填寫的權杖與中繼伺服器一致。",
		"mydesk.status.MRLY-404.title":   "目標設備目前未在中繼伺服器上線",
		"mydesk.status.MRLY-404.hint":    "該 9 位設備 ID 未註冊至目前中繼；請確認被控端已啟動服務、填寫相同中繼位址（連接埠 21118）並顯示中繼在線。",
		"mydesk.status.MRLY-502.title":   "無法連線公網中繼伺服器",
		"mydesk.status.MRLY-502.hint":    "中繼伺服器連線失敗，請檢查中繼 IP/網域、連接埠 21118 及雲端防火牆設定。",
		"mydesk.status.MRLY-504.title":   "中繼喚醒被控端建立通道逾時",
		"mydesk.status.MRLY-504.hint":    "中繼已通知被控端，但被控端未在 8 秒內建立資料通道；請檢查被控端網路與出站防火牆。",
		"mydesk.status.MRDP-410.title":   "被控端已主動結束本次遠端工作階段",
		"mydesk.status.MRDP-410.hint":    "遠端主機服務已停止或操作員主動中斷了連線；如需繼續遠控，請確認被控端在線後點擊「重新連線」。",
		"mydesk.status.MRDP-501.title":   "目標主機網域名稱 DNS 解析失敗",
		"mydesk.status.MRDP-501.hint":    "無法解析目標主機網域名稱，請檢查拼寫、本機 DNS / VPN 設定，或改用 IPv4/IPv6 位址直接連線。",
		"mydesk.status.MRDP-507.title":   "加密資料流 AEAD 完整性驗證失敗",
		"mydesk.status.MRDP-507.hint":    "ChaCha20-Poly1305 驗證標籤不符或封包長度異常，請重新連線並開啟 Debug (-vv) 檢視詳細診斷日誌。",
		"mydesk.status.MRDP-508.title":   "加密工作階段心跳保活逾時（遠端連線中斷）",
		"mydesk.status.MRDP-508.hint":    "連續 4.5 秒未收到遠端畫面或心跳回應；請檢查網路/VPN 穩定性，或遠端電腦是否進入休眠。",
		"mydesk.status.MRLY-400.title":   "公網中繼交握請求格式無效",
		"mydesk.status.MRLY-400.hint":    "中繼伺服器拒絕了請求封包或設備 ID 格式；請核對 9 位設備 ID 並確認版本相容。",
		"mydesk.status.MRLY-403.title":   "中繼伺服器原則已停用連接埠穿透功能",
		"mydesk.status.MRLY-403.hint":    "目前中繼啟用了 --no-port-tunnels 原則；請在 mydeskd 開啟連接埠穿透或改用標準設備 ID 遠控。",
		"mydesk.status.MRLY-409.title":   "設備 ID 在中繼伺服器上發生衝突或金鑰已綁定",
		"mydesk.status.MRLY-409.hint":    "該 9 位設備 ID 已被另一台在線主機佔用或綁定了不同的 Ed25519 主機金鑰；請為衝突主機更換設備 ID。",
		"mydesk.status.MRLY-410.title":   "中繼配對工作階段已過期或已取消",
		"mydesk.status.MRLY-410.hint":    "臨時中繼喚醒工作階段在資料通道配對完成前已失效；請點擊「重新連線」發起新一輪交握。",
		"mydesk.status.MRLY-426.title":   "中繼伺服器連接埠協定不符（非 MRLY v1 連接埠）",
		"mydesk.status.MRLY-426.hint":    "目前填寫的中繼位址未執行 MRLY v1 中繼協定（例如誤填被控端直連連接埠 21119、SSH 或 HTTPS）；中繼預設連接埠為 21118。",
		"mydesk.status.MRLY-501.title":   "公網中繼伺服器網域名稱 DNS 解析失敗",
		"mydesk.status.MRLY-501.hint":    "無法解析中繼伺服器網域名稱；請檢查網域拼寫與 DNS 連通性，或直接填寫中繼 IP:21118。",
		"mydesk.status.MRLY-503.title":   "公網中繼伺服器並行工作階段數已達上限",
		"mydesk.status.MRLY-503.hint":    "中繼伺服器已達 --max-sessions 上限；請稍後重試、調高 mydeskd 的 --max-sessions，或啟用 UDP P2P 直連。",
		"desk.debug_off":                 "除錯: 關",
		"desk.debug_tip":                 "切換 ssh -v 風格協定診斷日誌層級（關閉 -> -v -> -vv -> -vvv）",
		"mydesk.diag_retry_btn":          "診斷重連 (-v)",
		"mydesk.diag_retry_tip":          "自動展開底部協定日誌台並開啟 ssh -v 詳細狀態機診斷重新連線",
		"desk.mydesk_proto_log_title":    "MyDesk 即時協定交握與狀態機診斷日誌 (MRDP / MRLY)",
		"mydesk.mac_perm_ready_badge":    "macOS 螢幕錄製與輔助使用權限已就緒",
		"mydesk.mac_perm_both_missing":   "macOS 螢幕錄製與輔助使用權限未生效：遠端僅能看見桌布與 myterm 視窗，且無法操控鍵鼠。",
		"mydesk.mac_perm_screen_missing": "macOS 螢幕錄製權限未生效：系統已隱藏除桌布與 myterm 自身視窗以外的所有其他應用程式視窗。",
		"mydesk.mac_perm_access_missing": "macOS 輔助使用權限未生效：遠端滑鼠、滾輪與鍵盤控制已被系統 TCC 攔截。",
		"mydesk.mac_perm_stale_hint":     "若系統設定中開關已顯示開啟仍無效（多為更新後舊簽章快取失效或未重啟），請點擊「重設權限快取」，重新勾選後點擊「重啟應用生效」。",
		"mydesk.mac_btn_open_screen":     "開啟螢幕錄製設定",
		"mydesk.mac_btn_open_access":     "開啟輔助使用設定",
		"mydesk.mac_btn_reset_tcc":       "重設權限快取",
		"mydesk.mac_btn_relaunch":        "重啟應用生效",
		"mydesk.mac_tcc_reset_ok":        "已重設 macOS 舊簽章權限快取，請在系統設定中重新開啟權限並點擊「重啟應用生效」",
		"desk.mac_hud_both_denied":       "遠端 Mac 螢幕錄製與輔助使用權限未生效：其他視窗已被隱藏且無法操控鍵鼠（若已開啟請重設快取並重啟 myterm）。",
		"desk.mac_hud_screen_denied":     "遠端 Mac 螢幕錄製權限未生效：macOS 已隱藏除桌布與 myterm 以外的其他視窗，需在遠端授權並重啟。",
		"desk.mac_hud_access_denied":     "遠端 Mac 輔助使用權限未生效：遠端滑鼠與鍵盤輸入被 macOS TCC 攔截。",
		"desk.mac_btn_remote_prompt":     "在遠端開啟權限設定",
		"desk.mac_btn_remote_reset_tcc":  "重設遠端失效權限快取",
		"desk.mac_remote_req_sent":       "已向遠端 Mac 傳送系統權限設定與快取自癒指令",
	})

	mergeV148("ja", map[string]string{
		"mydesk.err_card_title":          "MyDesk リモート接続エラー",
		"mydesk.fix_prefix":              "対処方法: ",
		"mydesk.cancel_conn_btn":         "接続中止",
		"mydesk.cancelled_reason":        "[MRDP-400] ユーザーにより接続がキャンセルされました",
		"mydesk.status.MRDP-100.title":   "トランスポート接続を確立中",
		"mydesk.status.MRDP-100.hint":    "LAN UDP ブロードキャスト探索またはターゲットへ接続しています...",
		"mydesk.status.MRDP-101.title":   "E2EE 相互ハンドシェイクを実行中",
		"mydesk.status.MRDP-101.hint":    "X25519 鍵交換とアクセスパスワード HMAC 証明を検証しています...",
		"mydesk.status.MRDP-102.title":   "パスワード認証成功 - リモートホスト側の承認待ち",
		"mydesk.status.MRDP-102.hint":    "リモート側の myterm MyDesk パネルで30秒以内に「操作を許可」または「閲覧のみ」をクリックしてください（無人接続の場合はホスト側のローカル承認設定をオフにしてください）。",
		"mydesk.status.MRDP-400.title":   "接続先アドレスまたは URI 形式が無効です",
		"mydesk.status.MRDP-400.hint":    "正しい IPv4/IPv6 アドレス（例: 172.20.5.150:21119）、9桁のデバイスID（例: 842-195-637）、または mydesk:// URI を入力してください。",
		"mydesk.status.MRDP-401.title":   "アクセスパスワード認証に失敗しました",
		"mydesk.status.MRDP-401.hint":    "ホスト側 MyDesk パネルの10文字のアクセスパスワード（大文字・小文字を区別）を確認してください。",
		"mydesk.status.MRDP-403.title":   "リモートホストのユーザーにより接続が拒否されました",
		"mydesk.status.MRDP-403.hint":    "ホスト側で「拒否」が選択されました。相手先に確認するか、ホスト側のローカル承認要求を解除してください。",
		"mydesk.status.MRDP-404.title":   "ローカル LAN 上に該当デバイス ID が見つかりません",
		"mydesk.status.MRDP-404.hint":    "サブネット外またはインターネット経由の場合は中継サーバー（ポート 21118）を設定するか、IP:21119 で直接接続してください。",
		"mydesk.status.MRDP-408.title":   "リモートホストの承認がタイムアウトしました（30秒）",
		"mydesk.status.MRDP-408.hint":    "パスワードは一致しましたが、30秒以内にホスト側で承認されませんでした。無人接続ではホスト側のローカル承認要求をオフにしてください。",
		"mydesk.status.MRDP-409.title":   "リモートホストがビジー状態です（単一セッション排他モード）",
		"mydesk.status.MRDP-409.hint":    "既に別のクライアントが接続中です。ホスト側で複数同時接続を許可するか、既存セッションを切断してください。",
		"mydesk.status.MRDP-422.title":   "リモートデバイス ID の不一致を検出し遮断しました",
		"mydesk.status.MRDP-422.hint":    "接続先ホストのデバイス ID が指定値と一致しません。IP アドレスまたはデバイス ID を確認してください。",
		"mydesk.status.MRDP-426.title":   "接続先ポートのプロトコルが一致しません",
		"mydesk.status.MRDP-426.hint":    "直接接続にはホストポート 21119 を指定してください（中継ポート 21118 や SSH 22 ではありません）。",
		"mydesk.status.MRDP-429.title":   "パスワード試行回数超過（30秒クールダウン中）",
		"mydesk.status.MRDP-429.hint":    "ブルートフォース保護が作動しました。30秒待ってから正しいパスワードで再接続してください。",
		"mydesk.status.MRDP-502.title":   "リモートホストに接続を拒否されました",
		"mydesk.status.MRDP-502.hint":    "ホスト側 myterm で MyDesk サービスが起動しているか、ファイアウォールで TCP/UDP 21119 が許可されているか確認してください。",
		"mydesk.status.MRDP-503.title":   "ネットワーク到達不能または接続がリセットされました",
		"mydesk.status.MRDP-503.hint":    "ルーティング・VPN 接続・ファイアウォールによる切断がないか確認してください。",
		"mydesk.status.MRDP-504.title":   "接続またはハンドシェイクがタイムアウトしました",
		"mydesk.status.MRDP-504.hint":    "接続先ホストから応答がありません。IP アドレスとホスト側ファイアウォール（TCP/UDP 21119）を確認してください。",
		"mydesk.status.MRLY-401.title":   "中継サーバー認証トークンが拒否されました",
		"mydesk.status.MRLY-401.hint":    "クライアントとホストの中継トークンが中継サーバーの設定と一致しているか確認してください。",
		"mydesk.status.MRLY-404.title":   "対象デバイスが中継サーバー上でオフラインです",
		"mydesk.status.MRLY-404.hint":    "ホスト側で MyDesk サービスが起動し、同じ中継サーバー（ポート 21118）にオンライン登録されているか確認してください。",
		"mydesk.status.MRLY-502.title":   "中継サーバーに接続できません",
		"mydesk.status.MRLY-502.hint":    "中継サーバーのアドレスとポート（21118）およびファイアウォール設定を確認してください。",
		"mydesk.status.MRLY-504.title":   "中継サーバーからのホスト呼び出しがタイムアウトしました",
		"mydesk.status.MRLY-504.hint":    "ホストが8秒以内にデータトンネルを確立しませんでした。ホスト側の外向き通信設定を確認してください。",
		"mydesk.status.MRDP-410.title":   "リモートホストによりセッションが終了されました",
		"mydesk.status.MRDP-410.hint":    "ホスト側のサービス停止またはオペレーター操作により切断されました。再開する場合は「再接続」をクリックしてください。",
		"mydesk.status.MRDP-501.title":   "接続先ホスト名の DNS 名前解決に失敗しました",
		"mydesk.status.MRDP-501.hint":    "ホスト名のスペルや DNS / VPN 設定を確認するか、IPv4/IPv6 アドレスを直接指定してください。",
		"mydesk.status.MRDP-507.title":   "暗号化ストリームの AEAD 整合性検証エラー",
		"mydesk.status.MRDP-507.hint":    "ChaCha20-Poly1305 認証タグまたはレコード長が不正です。再接続するか Debug (-vv) でプロトコルログを確認してください。",
		"mydesk.status.MRDP-508.title":   "セッションのキープアライブ応答がタイムアウトしました",
		"mydesk.status.MRDP-508.hint":    "4.5秒以上ホストからの応答がありません。ネットワーク/VPN の瞬断やホスト側のスリープ状態を確認してください。",
		"mydesk.status.MRLY-400.title":   "中継サーバーへのリクエスト形式が無効です",
		"mydesk.status.MRLY-400.hint":    "9桁のデバイス ID 形式およびクライアントと mydeskd のバージョン互換性を確認してください。",
		"mydesk.status.MRLY-403.title":   "中継サーバーのポリシーによりポート公開機能が無効です",
		"mydesk.status.MRLY-403.hint":    "この中継サーバーでは --no-port-tunnels が有効です。mydeskd 側で許可するか通常のデバイス ID 接続を使用してください。",
		"mydesk.status.MRLY-409.title":   "中継サーバー上でデバイス ID が競合しています",
		"mydesk.status.MRLY-409.hint":    "このデバイス ID は既に別ホストで稼働中か別の Ed25519 鍵に固定されています。別のデバイス ID を設定してください。",
		"mydesk.status.MRLY-410.title":   "中継ランデブーセッションの有効期限が切れました",
		"mydesk.status.MRLY-410.hint":    "トンネル確立前に一時セッションが失効しました。「再接続」をクリックして新しいセッションを開始してください。",
		"mydesk.status.MRLY-426.title":   "中継サーバーポートのプロトコルが一致しません",
		"mydesk.status.MRLY-426.hint":    "指定された中継アドレスは MRLY v1 ではありません（ホストポート 21119 や SSH ではなく中継ポート 21118 を指定してください）。",
		"mydesk.status.MRLY-501.title":   "中継サーバーの DNS 名前解決に失敗しました",
		"mydesk.status.MRLY-501.hint":    "中継サーバーのドメイン名と DNS 設定を確認するか、IP:21118 を直接入力してください。",
		"mydesk.status.MRLY-503.title":   "中継サーバーの同時セッション上限に達しました",
		"mydesk.status.MRLY-503.hint":    "mydeskd の --max-sessions 上限に達しています。空きを待つか上限を引き上げるか UDP P2P モードを有効にしてください。",
		"desk.debug_off":                 "Debug: OFF",
		"desk.debug_tip":                 "ssh -v 形式のプロトコル診断ログ詳細度を切り替え (OFF -> -v -> -vv -> -vvv)",
		"mydesk.diag_retry_btn":          "診断再接続 (-v)",
		"mydesk.diag_retry_tip":          "下部のプロトコルログを開き ssh -v 詳細トレースを有効にして再接続します",
		"desk.mydesk_proto_log_title":    "MyDesk リアルタイムプロトコル診断ログ (MRDP / MRLY)",
		"mydesk.mac_perm_ready_badge":    "macOS 画面収録・アクセシビリティ権限 有効",
		"mydesk.mac_perm_both_missing":   "macOS の画面収録とアクセシビリティ権限が無効です。他アプリのウィンドウが非表示になり操作もブロックされています。",
		"mydesk.mac_perm_screen_missing": "macOS の画面収録権限が無効です。壁紙と myterm 以外のウィンドウがシステムにより非表示になっています。",
		"mydesk.mac_perm_access_missing": "macOS のアクセシビリティ権限が無効です。リモートからのマウス・キーボード操作がブロックされています。",
		"mydesk.mac_perm_stale_hint":     "システム設定で既にオンでも機能しない場合（更新後の古い署名キャッシュ等）は「権限キャッシュをリセット」を押して再許可し「再起動して適用」をクリックしてください。",
		"mydesk.mac_btn_open_screen":     "画面収録の設定",
		"mydesk.mac_btn_open_access":     "アクセシビリティ設定",
		"mydesk.mac_btn_reset_tcc":       "権限キャッシュをリセット",
		"mydesk.mac_btn_relaunch":        "再起動して適用",
		"mydesk.mac_tcc_reset_ok":        "macOS の古い TCC 署名キャッシュをリセットしました。システム設定で再度オンにして再起動してください",
		"desk.mac_hud_both_denied":       "リモート Mac の画面収録とアクセシビリティ権限が無効です。他アプリのウィンドウが隠され操作もブロックされています。",
		"desk.mac_hud_screen_denied":     "リモート Mac の画面収録権限が無効です。許可して再起動するまで壁紙と myterm 以外のウィンドウは表示されません。",
		"desk.mac_hud_access_denied":     "リモート Mac のアクセシビリティ権限が無効です。マウス・キーボード操作が macOS によりブロックされています。",
		"desk.mac_btn_remote_prompt":     "リモートで権限設定を開く",
		"desk.mac_btn_remote_reset_tcc":  "リモートの権限キャッシュをリセット",
		"desk.mac_remote_req_sent":       "リモート Mac ホストへ権限設定・キャッシュリセット要求を送信しました",
	})
}

// FormatMyDeskDiagnostic resolves any MyDesk connection failure string into its canonical `StatusCode`,
// localized cause title, localized troubleshooting guidance, and stripped technical detail.
func FormatMyDeskDiagnostic(app *AppState, reason string) (code mydesk.StatusCode, title, hint, cleanDetail string) {
	return FormatMyDeskDiagnosticForScheme(app, reason, false)
}

// FormatMyDeskDiagnosticForScheme resolves `reason` into a canonical `StatusCode` + localized title & troubleshooting hint.
// When `forceMyDeskFallback == true` (i.e. a `mydesk://` tab), any unexpected unbadged error string is deterministically
// classified through `mydesk.ClassifyProtocolError` so the UI NEVER collapses into an uncoded generic failure card.
func FormatMyDeskDiagnosticForScheme(app *AppState, reason string, forceMyDeskFallback bool) (code mydesk.StatusCode, title, hint, cleanDetail string) {
	code = mydesk.ExtractStatusCode(reason)
	if code == "" && forceMyDeskFallback && strings.TrimSpace(reason) != "" {
		viaRelay := strings.Contains(strings.ToLower(reason), "mydesk relay:") || strings.Contains(strings.ToLower(reason), "relay ")
		stage := "session"
		if viaRelay {
			stage = "relay"
		}
		if cErr := mydesk.ClassifyProtocolError(errors.New(reason), stage, "", viaRelay); cErr != nil {
			code = mydesk.ExtractStatusCode(cErr.Error())
		}
		if code == "" {
			code = mydesk.StatusNetUnreachable
		}
	}
	cleanDetail = mydesk.StripStatusCodePrefix(reason)
	if app == nil {
		if code != "" {
			title = mydesk.StatusTitleEN(code)
		}
		return code, title, "", cleanDetail
	}
	if code != "" {
		tKey := "mydesk.status." + string(code) + ".title"
		hKey := "mydesk.status." + string(code) + ".hint"
		title = app.T(tKey)
		if title == tKey {
			title = mydesk.StatusTitleEN(code)
		}
		hint = app.T(hKey)
		if hint == hKey {
			hint = ""
		}
	}
	return code, title, hint, cleanDetail
}

// FormatMyDeskErrorSummaryPeek builds a single-line localized `[CODE] Title — detail` summary safe for non-reactive callbacks.
func FormatMyDeskErrorSummaryPeek(app *AppState, reason string) string {
	code := mydesk.ExtractStatusCode(reason)
	clean := mydesk.StripStatusCodePrefix(reason)
	if code == "" {
		return strings.TrimSpace(reason)
	}
	if app != nil {
		tKey := "mydesk.status." + string(code) + ".title"
		title := app.TP(tKey)
		if title != "" && title != tKey {
			if clean != "" {
				return "[" + string(code) + "] " + title + " — " + clean
			}
			return "[" + string(code) + "] " + title
		}
	}
	if clean != "" {
		return "[" + string(code) + "] " + clean
	}
	return "[" + string(code) + "] " + mydesk.StatusTitleEN(code)
}

// ExtractLatestMyDeskProgressStage inspects `logText` from bottom to top for the most recent `[MRDP-1xx]` handshake stage.
func ExtractLatestMyDeskProgressStage(logText string) (code mydesk.StatusCode, rawLine string) {
	lines := strings.Split(strings.TrimSpace(logText), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		ln := strings.TrimSpace(lines[i])
		if ln == "" {
			continue
		}
		if rawLine == "" {
			rawLine = ln
		}
		c := mydesk.ExtractStatusCode(ln)
		if c == mydesk.StatusApprovalPending || c == mydesk.StatusHandshaking || c == mydesk.StatusDialing {
			return c, ln
		}
	}
	return "", rawLine
}
