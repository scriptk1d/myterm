/**
 * @file i18n_v148.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) and diagnostic formatter for `myterm v1.48.0`:
 *        Standardized `MyDesk` (`MRDP-*`) and Public NAT Relay (`MRLY-*`) protocol status code titles and
 *        actionable troubleshooting hints.
 * @ingroup workbench
 */
package workbench

import (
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
	})
}

// FormatMyDeskDiagnostic resolves any MyDesk connection failure string into its canonical `StatusCode`,
// localized cause title, localized troubleshooting guidance, and stripped technical detail.
func FormatMyDeskDiagnostic(app *AppState, reason string) (code mydesk.StatusCode, title, hint, cleanDetail string) {
	code = mydesk.ExtractStatusCode(reason)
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
