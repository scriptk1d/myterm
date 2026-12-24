/**
 * @file i18n_v130.go
 * @brief Four-language UI translations (`en`, `zh-CN`, `zh-TW`, `ja`) for `myterm v1.30.0`:
 *        1. `MIT NO Anthropic` open-source license notice (`about.license_notice`)
 *        2. Cloudflare Penetration Tunnels (`cloudflared` Quick Tunnels, Zero-Trust Token Tunnels, Pure-Go Access WebSocket Bridge, 1-click installer)
 * @ingroup workbench
 */
package workbench

func init() {
	mergeV130 := func(lang string, entries map[string]string) {
		dst, ok := uiCatalogs[lang]
		if !ok {
			dst = make(map[string]string, len(entries))
			uiCatalogs[lang] = dst
		}
		for k, v := range entries {
			dst[k] = v
		}
	}

	mergeV130("en", map[string]string{
		"about.license_notice": "Dual-licensed under MIT NO Anthropic and MIT + No Capture (MITNC-1.1): free to use, modify, and distribute for everyone except Anthropic, PBC (and its affiliates/AI services) and Excluded Parties under MITNC-1.1.",

		"ops.act_logs":                "Logs",
		"tunnels.filter_cftunnel":     "Cloudflare",
		"menu.cloudflare_tunnel":      "Cloudflare Penetration Tunnel (cloudflared)…",
		"cftunnel.expose_public_btn":  "Cloudflare Public Link",
		"cftunnel.title":              "Cloudflare Penetration Tunnel (cloudflared)",
		"cftunnel.desc":               "Expose local Web/File/TCP services publicly via trycloudflare.com or Zero-Trust Tokens, and connect to remote Cloudflare Tunnel SSH/RDP/MyDesk hosts in pure Go.",
		"cftunnel.detect_btn":         "Re-detect cloudflared binary",
		"cftunnel.bin_missing":        "cloudflared not found (Pure-Go Client Access still works!)",
		"cftunnel.install_btn":        "Auto-Install",
		"cftunnel.installing_short":   "Downloading cloudflared…",
		"cftunnel.installing_msg":     "Downloading official cloudflared binary from GitHub Releases…",
		"cftunnel.installed_msg":      "Installed official cloudflared binary",
		"cftunnel.pick_bin":           "Select Custom cloudflared Executable",
		"cftunnel.tab_quick":          "Quick Tunnel",
		"cftunnel.tab_token":          "Zero-Trust Token",
		"cftunnel.tab_access":         "Client Access",
		"cftunnel.origin_ph":          "Local service URL (e.g. http://127.0.0.1:8799 or tcp://127.0.0.1:22)",
		"cftunnel.preset_fileshare":   "File Share",
		"cftunnel.preset_webshare":    "Screen Share",
		"cftunnel.mail_ph":            "Allowed Email OTP (Optional, e.g. *@corp.com)",
		"cftunnel.no_tls_verify":      "Skip local TLS cert verify",
		"cftunnel.start_quick_btn":    "Start Public Tunnel",
		"cftunnel.token_name_ph":      "Tunnel Label",
		"cftunnel.token_ph":           "Paste Zero-Trust Tunnel Token (eyJ... or service install command)",
		"cftunnel.start_token_btn":    "Start Token Tunnel",
		"cftunnel.access_host_ph":     "Remote Cloudflare Hostname (e.g. ssh.example.com)",
		"cftunnel.access_user_ph":     "Username (Optional, e.g. root)",
		"cftunnel.access_use_cli":     "Use cloudflared CLI (Browser SSO)",
		"cftunnel.access_connect_btn": "Bridge & Open Tab",
		"cftunnel.stop_btn":           "Stop",
		"cftunnel.allocating_url":     "Allocating trycloudflare.com edge URL…",
		"cftunnel.open_browser":       "Open",
		"cftunnel.open_tab_btn":       "Open Session",
		"cftunnel.started_quick_msg":  "Started Cloudflare Quick Penetration Tunnel",
		"cftunnel.started_token_msg":  "Started Cloudflare Zero-Trust Token Tunnel",
	})

	mergeV130("zh-CN", map[string]string{
		"about.license_notice": "本软件采用 MIT NO Anthropic 与 MIT + No Capture (MITNC-1.1) 多重协议发布：除 Anthropic, PBC 及其关联方与 AI 模型/服务，以及 MITNC-1.1 规定的 Excluded Party 外，任何人均可自由使用、修改与分发。",

		"ops.act_logs":                "日志",
		"tunnels.filter_cftunnel":     "CF 穿透",
		"menu.cloudflare_tunnel":      "Cloudflare 内网穿透隧道 (cloudflared)…",
		"cftunnel.expose_public_btn":  "Cloudflare 公网穿透",
		"cftunnel.title":              "Cloudflare 内网穿透隧道 (cloudflared)",
		"cftunnel.desc":               "免账号一键生成 trycloudflare.com 公网 HTTPS 穿透链接、托管 Zero-Trust 令牌隧道，并内置纯 Go WebSocket 客户端直连远端 Cloudflare 隧道主机。",
		"cftunnel.detect_btn":         "重新检测 cloudflared 可执行文件",
		"cftunnel.bin_missing":        "未检测到 cloudflared（纯 Go 客户端接入仍可直接使用）",
		"cftunnel.install_btn":        "一键下载安装",
		"cftunnel.installing_short":   "正在下载官方 cloudflared…",
		"cftunnel.installing_msg":     "正在从 GitHub 官方仓库下载安装 cloudflared…",
		"cftunnel.installed_msg":      "已自动安装官方 cloudflared",
		"cftunnel.pick_bin":           "手动选择本地 cloudflared 可执行文件",
		"cftunnel.tab_quick":          "免号快速穿透",
		"cftunnel.tab_token":          "Zero-Trust 令牌",
		"cftunnel.tab_access":         "客户端接入",
		"cftunnel.origin_ph":          "本地源站地址 (如 http://127.0.0.1:8799 或 tcp://127.0.0.1:22)",
		"cftunnel.preset_fileshare":   "当前文件共享",
		"cftunnel.preset_webshare":    "当前屏幕共享",
		"cftunnel.mail_ph":            "访问邮箱白名单 OTP (可选，如 *@example.com)",
		"cftunnel.no_tls_verify":      "忽略本地自签证书",
		"cftunnel.start_quick_btn":    "启动公网穿透",
		"cftunnel.token_name_ph":      "隧道备注名",
		"cftunnel.token_ph":           "粘贴 Zero-Trust 隧道 Token (eyJ... 或完整安装命令)",
		"cftunnel.start_token_btn":    "启动令牌隧道",
		"cftunnel.access_host_ph":     "远端 Cloudflare 隧道域名 (如 ssh.example.com)",
		"cftunnel.access_user_ph":     "登录用户名 (可选，如 root)",
		"cftunnel.access_use_cli":     "调用 CLI 浏览器认证",
		"cftunnel.access_connect_btn": "接入并打开会话",
		"cftunnel.stop_btn":           "停止",
		"cftunnel.allocating_url":     "正在向 Cloudflare 边缘节点申请公网域名…",
		"cftunnel.open_browser":       "浏览器打开",
		"cftunnel.open_tab_btn":       "打开会话",
		"cftunnel.started_quick_msg":  "已启动 Cloudflare 免账号快速公网穿透隧道",
		"cftunnel.started_token_msg":  "已启动 Cloudflare Zero-Trust 令牌穿透隧道",
	})

	mergeV130("zh-TW", map[string]string{
		"about.license_notice": "本軟體採用 MIT NO Anthropic 與 MIT + No Capture (MITNC-1.1) 多重授權條款發布：除 Anthropic, PBC 及其關係企業與 AI 模型/服務，以及 MITNC-1.1 規範的 Excluded Party 外，任何人皆可自由使用、修改與散佈。",

		"ops.act_logs":                "日誌",
		"tunnels.filter_cftunnel":     "CF 穿透",
		"menu.cloudflare_tunnel":      "Cloudflare 內網穿透通道 (cloudflared)…",
		"cftunnel.expose_public_btn":  "Cloudflare 公網穿透",
		"cftunnel.title":              "Cloudflare 內網穿透通道 (cloudflared)",
		"cftunnel.desc":               "免帳號一鍵產生 trycloudflare.com 公網 HTTPS 穿透連結、託管 Zero-Trust 權杖通道，並內建純 Go WebSocket 用戶端直連遠端 Cloudflare 通道主機。",
		"cftunnel.detect_btn":         "重新偵測 cloudflared 執行檔",
		"cftunnel.bin_missing":        "未偵測到 cloudflared（純 Go 用戶端接入仍可直接使用）",
		"cftunnel.install_btn":        "一鍵下載安裝",
		"cftunnel.installing_short":   "正在下載官方 cloudflared…",
		"cftunnel.installing_msg":     "正在從 GitHub 官方儲存庫下載安裝 cloudflared…",
		"cftunnel.installed_msg":      "已自動安裝官方 cloudflared",
		"cftunnel.pick_bin":           "手動選擇本機 cloudflared 執行檔",
		"cftunnel.tab_quick":          "免號快速穿透",
		"cftunnel.tab_token":          "Zero-Trust 權杖",
		"cftunnel.tab_access":         "用戶端接入",
		"cftunnel.origin_ph":          "本機來源位址 (如 http://127.0.0.1:8799 或 tcp://127.0.0.1:22)",
		"cftunnel.preset_fileshare":   "目前檔案共享",
		"cftunnel.preset_webshare":    "目前螢幕共享",
		"cftunnel.mail_ph":            "存取信箱白名單 OTP (選填，如 *@example.com)",
		"cftunnel.no_tls_verify":      "忽略本機自簽憑證",
		"cftunnel.start_quick_btn":    "啟動公網穿透",
		"cftunnel.token_name_ph":      "通道備註名稱",
		"cftunnel.token_ph":           "貼上 Zero-Trust 通道 Token (eyJ... 或安裝指令)",
		"cftunnel.start_token_btn":    "啟動權杖通道",
		"cftunnel.access_host_ph":     "遠端 Cloudflare 通道網域 (如 ssh.example.com)",
		"cftunnel.access_user_ph":     "登入使用者名稱 (選填，如 root)",
		"cftunnel.access_use_cli":     "呼叫 CLI 瀏覽器驗證",
		"cftunnel.access_connect_btn": "接入並開啟工作階段",
		"cftunnel.stop_btn":           "停止",
		"cftunnel.allocating_url":     "正在向 Cloudflare 邊緣節點申請公網網址…",
		"cftunnel.open_browser":       "瀏覽器開啟",
		"cftunnel.open_tab_btn":       "開啟工作階段",
		"cftunnel.started_quick_msg":  "已啟動 Cloudflare 免帳號快速公網穿透通道",
		"cftunnel.started_token_msg":  "已啟動 Cloudflare Zero-Trust 權杖穿透通道",
	})

	mergeV130("ja", map[string]string{
		"about.license_notice": "本ソフトウェアは MIT NO Anthropic および MIT + No Capture (MITNC-1.1) のマルチライセンスで提供されます（Anthropic, PBC とその関連会社・AI サービス、および MITNC-1.1 の Excluded Party を除外し、それ以外のすべての利用者に自由な使用・改変・再配布を許諾します）。",

		"ops.act_logs":                "ログ",
		"tunnels.filter_cftunnel":     "CF トンネル",
		"menu.cloudflare_tunnel":      "Cloudflare 貫通トンネル (cloudflared)…",
		"cftunnel.expose_public_btn":  "Cloudflare 公開リンク",
		"cftunnel.title":              "Cloudflare 貫通トンネル (cloudflared)",
		"cftunnel.desc":               "アカウント不要の trycloudflare.com 公開 HTTPS トンネル、Zero-Trust トークントンネル、および純粋 Go 製 WebSocket Access クライアント接続を提供します。",
		"cftunnel.detect_btn":         "cloudflared バイナリを再検出",
		"cftunnel.bin_missing":        "cloudflared 未検出（純 Go クライアント接続はそのまま利用可能）",
		"cftunnel.install_btn":        "自動インストール",
		"cftunnel.installing_short":   "公式 cloudflared をダウンロード中…",
		"cftunnel.installing_msg":     "GitHub 公式リリースから cloudflared をダウンロードしています…",
		"cftunnel.installed_msg":      "公式 cloudflared をインストールしました",
		"cftunnel.pick_bin":           "ローカルの cloudflared 実行ファイルを選択",
		"cftunnel.tab_quick":          "クイック公開",
		"cftunnel.tab_token":          "Zero-Trust トークン",
		"cftunnel.tab_access":         "クライアント接続",
		"cftunnel.origin_ph":          "ローカルオリジン URL (例: http://127.0.0.1:8799 または tcp://127.0.0.1:22)",
		"cftunnel.preset_fileshare":   "ファイル共有",
		"cftunnel.preset_webshare":    "画面共有",
		"cftunnel.mail_ph":            "許可メール OTP (任意、例: *@example.com)",
		"cftunnel.no_tls_verify":      "自己署名 TLS 検証をスキップ",
		"cftunnel.start_quick_btn":    "公開トンネル開始",
		"cftunnel.token_name_ph":      "トンネル名",
		"cftunnel.token_ph":           "Zero-Trust トークン (eyJ... またはインストールコマンド)",
		"cftunnel.start_token_btn":    "トークントンネル開始",
		"cftunnel.access_host_ph":     "リモート Cloudflare ホスト名 (例: ssh.example.com)",
		"cftunnel.access_user_ph":     "ユーザー名 (任意、例: root)",
		"cftunnel.access_use_cli":     "CLI ブラウザ認証を使用",
		"cftunnel.access_connect_btn": "接続してタブを開く",
		"cftunnel.stop_btn":           "停止",
		"cftunnel.allocating_url":     "Cloudflare エッジから公開 URL を取得中…",
		"cftunnel.open_browser":       "開く",
		"cftunnel.open_tab_btn":       "セッションを開く",
		"cftunnel.started_quick_msg":  "Cloudflare クイック公開トンネルを開始しました",
		"cftunnel.started_token_msg":  "Cloudflare Zero-Trust トークントンネルを開始しました",
	})
}
