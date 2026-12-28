# 用 25 行代码拼装你的专属工具（可组合模块化工作台指南）

> **语言**：简体中文 | [English](../../en/guides/modular-workbench.md) · [返回文档首页](../README.md) · [AI 极速构建手册 (`AGENTS.md`)](../../../AGENTS.md)

`myterm` 采用 **100% 纯 Go（`CGO_ENABLED=0`）单仓库零耦合可组合原生 GPU 工作台架构**。无论是包含全部 16 个模块的 `myterm` 旗舰工作台（根目录 `main.go`），还是极致轻量的单一职责桌面工具（`cmd/*`），均通过声明式 `wb.Module` 功能积木在同一个生产级主骨架内核（`pkg/wb` + `pkg/workbench`）上编排构建。

无论你想让自己的 AI 快速拼装一个 **带快捷命令的极简终端**、**SSH + 图形桌面远控工具**、**独立 MyDesk 远控服务端与客户端**、**独立文件浏览器**，还是 **密码学 + KeePass 保险库**，都只需 **约 25 行 Go 代码** 即可直接编译出跨 Windows / macOS / Linux 的原生 GPU 单文件应用。

---

## 1. 三层解耦单仓库架构

1. **主骨架编排内核（`pkg/wb` + `pkg/workbench`）**：
   - 统一负责资源、窗口、页面与插槽调度：原生窗口管理、`0px` 直角边框、自定义标题与菜单栏、五区拖拽停靠（**未挂载面板的左/右/底停靠区自动坍缩为 `0px`**）、浮动子窗口与独立 OS 窗口分离、递归 N 叉树分屏（`SplitTree`）、命令面板（`Ctrl+K`）、四语种实时切换（`zh-CN` / `zh-TW` / `en` / `ja`）、`500+` 主题、隐私锁屏、系统托盘、UAC / `pkexec` / `setcap` 最小权限提权、按应用隔离的 AES-256-GCM 配置库（`~/.config/<AppSpec.ID>/vault.json`）、无头 CLI 守护参数分发，以及跨模块强类型能力总线（`wb.Provide[T]` / `wb.Use[T]`）。
   - 严格保证 **零反向耦合**：`pkg/wb` 与所有 `pkg/*` 绝不导入 `myterm/modules/*`，历史 `internal/` 单体目录已彻底消除。
2. **纯 Go 领域协议与引擎层（`pkg/*`，共 56 个包）**：
   - 独立的底层协议与算法引擎（`pkg/vtterm`、`pkg/protocol`、`pkg/remotedesk`、`pkg/mydesk`、`pkg/libvirt`、`pkg/wireguard`、`pkg/cryptolab`、`pkg/keepass`、`pkg/keyring`、`pkg/nettopo`、`pkg/geoip`、`pkg/netdiag`、`pkg/s3vendor`、`pkg/rsync`、`pkg/relay`、`pkg/httpfileshare` 等）。
3. **16 个零横向耦合可插拔功能模块（`modules/*`）**：
   - 每个功能独立封装为 `modules/<name>` 并实现 `wb.Module` 接口。
   - **零横向导入契约**（CI 通过 Go AST 语法树扫描强制校验）：任意 `modules/A` 绝不导入 `modules/B`。当相关模块同时被编排进应用时，主骨架自动通过强类型能力接口完成联动对接：
     - 同时挂载 `term`（或 `remote`）+ `quickcmd`：通过 `wb.TerminalSinkCap` 自动激活快捷指令面板与终端右键片段注入。
     - 同时挂载 `remote` + `keepass`：通过 `wb.CredentialProviderCap` 自动激活连接凭证与 1 秒实时 TOTP 填充。
     - 同时挂载 `filer` + `remote`（或 `s3cloud`）：通过 `wb.VFSProviderCap` 自动将活跃 SFTP/S3/WebDAV 会话挂载至文件浏览器。
     - 同时挂载 `filer`（或 `term`）+ `cryptolab`：通过 `wb.CryptoServiceCap` 在文件与终端右键菜单自动挂载「送入密码学流水线分析」入口。

*（纯通用原子 UI 组件库仍独立维护于 `scriptk1d/nothing` 仓库，与业务工程清晰解耦。）*

---

## 2. 全部 16 个可插拔功能模块速查

| 模块包路径 | 常用配置项 | 对外能力与挂载界面 |
| :--- | :--- | :--- |
| `myterm/modules/term` | `WithAutoOpen`, `WithWorkDir`, `WithSmoothCursor` | GPU VT520 终端（`pkg/vtterm`）、平滑滑动与呼吸渐变光标、`OSC 133` 命令块（`TerminalSinkCap`） |
| `myterm/modules/quickcmd` | `WithSlot`, `WithDefaultOpen`, `WithSnippets` | 可停靠快捷指令面板与 `{{var}}` 参数化模板，自动向活跃终端下发指令 |
| `myterm/modules/remote` | `WithBookmarksSidebar` | SSHv2（`ControlMaster` 复用）、SFTP、Telnet、纯 Go Rsync v27、VNC（RFB 3.8）与 RDP 远程桌面（`TerminalSinkCap`, `VFSProviderCap`, `URIOpenerCap`） |
| `myterm/modules/mydesk` | `WithAutoOpenTab`, `WithRoles` | 零信任 `X25519 + ChaCha20-Poly1305` E2EE 远程控制客户端、服务端、Windows `LocalSystem` 服务及 13 个 `--mydesk-*` CLI 守护参数 |
| `myterm/modules/filer` | `WithSlot`, `WithAutoOpenTab`, `WithRoles` | 本地与远端多协议 VFS 文件浏览器、多选跨端复制粘贴/ZIP 压缩解压、目录差异同步、全局搜索与内置代码编辑器 |
| `myterm/modules/nettopo` | `WithAutoOpenTab` | 1:1 等比缩放本机及 SSH 远端网络拓扑画布、GeoIP MMDB 地区标识、TCP/TLS 路径诊断与 L2–L7 抓包协议解析器 |
| `myterm/modules/s3cloud` | — | 10 大云厂商 S3 对象存储双栏工作台（AWS / R2 / OSS / COS / GCS / Spaces / MinIO）、WebDAV、FTP/FTPS 与 TFTP（`VFSProviderCap`） |
| `myterm/modules/kvm` | `WithAutoOpenTab` | 原生 Libvirt XDR RPC 虚拟化工作台、虚拟机快速创建向导、内嵌 VNC 与多路串口/VirtIO 控制台切换 |
| `myterm/modules/wireguard` | — | 用户态 `netstack` 与系统 TUN WireGuard 网格组网工作台、`wg://` 跳板拨号与 `--install-wintun` 驱动助手 |
| `myterm/modules/cryptolab` | `WithAutoOpenTab` | 82 算子可视化密码学与编解码配方流水线工作台（哈希、AEAD、KDF、非对称密钥、X.509、JWT 等，`CryptoServiceCap`） |
| `myterm/modules/serialpkt` | `WithAutoOpenTab` | 硬件 UART 串口、Raw TCP/UDP/WS/Unix 套接字、CRC/Modbus/SLIP 分帧、`MYTP-1` 串口 VFS 与十六进制报文分析仪 |
| `myterm/modules/tunnels` | `WithSlot`, `WithDefaultOpen`, `WithSnippets` | 多跳 SOCKS5/HTTP/TLS/WS/SSH 代理链、Cloudflare 隧道、公网端口穿透、屏幕 Web 分享与 PIN 保护 HTTP 文件分享 |
| `myterm/modules/opsmon` | `WithSlot`, `WithDefaultOpen`, `WithSnippets` | 主机 CPU/内存/磁盘/网卡实时监控、进程与监听端口管理、Docker/Podman/K8s/`systemd`/Windows 服务、Tmux 与 Crontab |
| `myterm/modules/automation` | — | 多步运维剧本（Playbook）、集群并发批处理、`Expect -> Send` 规则、6 格式会话迁移向导与 `.cast` 终端回放 |
| `myterm/modules/keepass` | `WithAutoOpenTab`, `WithDefaultVaultPath` | 原生 KeePass KDBX 3.1/4.x（`Argon2id`/`Argon2d`/`ChaCha20`）密码库、SSH 密钥环与 1 秒实时 RFC 6238 TOTP（`CredentialProviderCap`） |
| `myterm/modules/editor` | — | 语法高亮代码编辑器、可执行代码块的加密 Markdown 会话/独立笔记、Myers 双栏文本差异对比与大纲时间线 |

---

## 3. 常见专属工具组合示例

### 组合一：带快捷命令的极简终端（`cmd/quickterm`）

仅挂载 GPU 终端与右侧快捷指令栏；左侧与底部停靠区自动坍缩为 `0px`，不出现任何多余的远程桌面、S3 或虚拟化菜单：

```go
package main

import (
	"log"

	"myterm/modules/quickcmd"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	if err := wb.Run(wb.AppSpec{
		ID:    "quickterm",
		Title: "QuickTerm",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	}); err != nil {
		log.Fatal(err)
	}
}
```

### 组合二：SSH 与桌面远程连接套件 + KeePass 自动填充（`cmd/remotedesk`）

```go
Modules: []wb.Module{
	remote.New(remote.WithBookmarksSidebar(true, true)),
	quickcmd.New(),
	keepass.New(),
}
```

### 组合三：独立 MyDesk 远控客户端 + 被控服务端 + 公网中继（`cmd/mydesk-app`）

单个二进制同时提供图形化 MyDesk 远控主控/被控工作台以及无头 `--mydesk-relay` / `--mydesk-service` 守护模式：

```go
Modules: []wb.Module{
	mydesk.New(mydesk.WithAutoOpenTab(true), mydesk.WithRoles(true, true, true)),
}
```

### 组合四：独立密码学流水线 + KeePass 密钥保险库（`cmd/ciphervault`）

仅挂载 82 算子 CryptoLab 密码学工作台与原生 KDBX 4.x + TOTP 保险库，零远程连接弹窗与无关网络驱动：

```go
Modules: []wb.Module{
	keepass.New(keepass.WithAutoOpenTab(true)),
	cryptolab.New(),
}
```

---

## 4. 一键编译任意预设或自定义工具

所有组合工具均在 Linux、Windows、macOS 下以 `CGO_ENABLED=0` 直接编译为单文件原生程序：

```bash
# 编译挂载全部 16 个模块的完整版 myterm
CGO_ENABLED=0 go build -trimpath -o myterm .

# 按需编译任意轻量独立预设工具
CGO_ENABLED=0 go build -trimpath -o quickterm       ./cmd/quickterm
CGO_ENABLED=0 go build -trimpath -o remotedesk      ./cmd/remotedesk
CGO_ENABLED=0 go build -trimpath -o mydesk-app      ./cmd/mydesk-app
CGO_ENABLED=0 go build -trimpath -o filer-app       ./cmd/filer-app
CGO_ENABLED=0 go build -trimpath -o ciphervault     ./cmd/ciphervault
CGO_ENABLED=0 go build -trimpath -o nettopo-app     ./cmd/nettopo-app
CGO_ENABLED=0 go build -trimpath -o kvm-studio      ./cmd/kvm-studio
CGO_ENABLED=0 go build -trimpath -o serial-analyzer ./cmd/serial-analyzer
```

如需编写全新的自定义 `wb.Module`（注册侧边停靠面板、主视图 Studio 标签页、命令面板动作、全局快捷键、状态栏实时徽标或 CLI 参数），请直接参考根目录 **[`AGENTS.md`](../../../AGENTS.md)** 中的完整源码模板。
