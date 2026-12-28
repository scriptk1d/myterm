# 可组合模块化工作台架构指南

`myterm` 采用 **100% 纯 Go（`CGO_ENABLED=0`）单仓库零耦合可组合原生 GPU 工作台架构**。无论是完整的 `myterm` 主程序（根目录 `main.go`），还是按需裁剪的轻量级专属桌面工具（`cmd/*`），均通过声明式 `wb.Module` 模块积木在同一个生产级工作台内核（`pkg/wb` + `pkg/workbench`）上编排构建。

## 三层解耦单仓库架构

1. **主骨架编排内核（`pkg/wb` + `pkg/workbench`）**：
   - 统一负责原生窗口管理、0px 直角外框、自定义标题与菜单栏、五区拖拽停靠（未挂载面板的侧栏/底栏自动坍缩为 `0px`）、浮动子窗口与独立 OS 窗口分离、递归 N 叉树分屏（`SplitTree`）、命令面板（`Ctrl+K`）、四语种实时切换（`zh-CN` / `zh-TW` / `en` / `ja`）、30+ 终端与界面同步主题、隐私锁屏、系统托盘、UAC / `pkexec` / `setcap` 最小权限提权、按应用隔离的 AES-256-GCM 配置保险库、无头 CLI 守护进程分发，以及跨模块强类型能力总线（`wb.Provide[T]` / `wb.Use[T]`）。
   - 严格执行 **零反向耦合**：`pkg/wb` 绝不导入任何 `myterm/modules/*`，历史遗留的 `internal/` 单体目录已彻底移除。
2. **领域协议与底层引擎层（`pkg/*`）**：
   - 46 个纯 Go 协议与核心引擎包（`pkg/vtterm`、`pkg/protocol`、`pkg/remotedesk`、`pkg/mydesk`、`pkg/libvirt`、`pkg/wireguard`、`pkg/cryptolab`、`pkg/keepass`、`pkg/keyring`、`pkg/nettopo`、`pkg/geoip`、`pkg/s3vendor`、`pkg/rsync`、`pkg/relay`、`pkg/httpfileshare` 等），既可独立无头调用，也可由功能模块封装挂载。
3. **16 个零横向耦合功能模块（`modules/*`）**：
   - 每个业务功能独立封装于 `modules/<name>`，仅实现 `wb.Module` 接口。
   - **零横向导入契约**（CI 通过 `go/parser` AST 静态审计强制守护）：任意 `modules/A` 绝不导入 `modules/B`。跨模块协同（如 KeePass 自动填充 SSH/MyDesk 凭证、快捷指令向终端注入命令、文件浏览器将文件一键送入密码学流水线）完全通过强类型能力契约（`TerminalSinkCap`、`CredentialProviderCap`、`VFSProviderCap`、`CryptoServiceCap`、`URIOpenerCap`）与 `FeatureID` 动态插槽自动对接。

## 全部 16 个可插拔功能模块一览

| 模块包路径 | 核心功能与对外能力 |
| --- | --- |
| `modules/term` | GPU 虚拟终端（`pkg/vtterm`）、平滑移动与呼吸渐变光标、OSC 133 语义命令块（`TerminalSinkCap`） |
| `modules/quickcmd` | 可停靠快捷指令面板与 `{{param}}` 参数化模板，自动向活跃终端流式下发指令 |
| `modules/remote` | SSHv2、SFTP、Telnet、纯 Go Rsync、VNC（RFB 3.8）与 RDP 远程桌面（`TerminalSinkCap`、`VFSProviderCap`、`URIOpenerCap`） |
| `modules/mydesk` | 零信任 X25519 + ChaCha20-Poly1305 端到端加密远程控制客户端、服务端、Windows 系统服务与 `--mydesk-*` CLI 守护进程 |
| `modules/filer` | 本地与远程多协议 VFS 文件浏览器、目录差异同步、全局文件搜索与弹窗编辑器 |
| `modules/nettopo` | 1:1 等比缩放主机与网络拓扑画布、GeoIP MMDB 地区标识与 TCP/TLS 路径诊断 |
| `modules/s3cloud` | 多云 S3 对象存储（AWS / R2 / OSS / COS / GCS / Spaces / MinIO）、WebDAV、FTP/FTPS 与 TFTP |
| `modules/kvm` | 原生 Libvirt XDR RPC 虚拟化工作台、统一网络源选择器、多串口/VirtIO 控制台切换与嵌入式 VNC 控制台 |
| `modules/wireguard` | 用户态 `netstack` 与系统 TUN WireGuard 组网工作台及 `--install-wintun` 驱动助手 |
| `modules/cryptolab` | 82 种算子可视化密码学与编码配方流水线工作台（哈希、AEAD、KDF、非对称签名、JWT 等，`CryptoServiceCap`） |
| `modules/serialpkt` | 硬件 UART 串口、Raw TCP/UDP/WebSocket/Unix 总线、CRC/SLIP 分帧与十六进制报文分析仪 |
| `modules/tunnels` | 多跳 SOCKS5/HTTP 代理链、Cloudflare 隧道、公网端口穿透、屏幕 Web 共享与 PIN 保护临时 HTTP 文件共享 |
| `modules/opsmon` | 主机 CPU/内存/磁盘/网卡实时监控、进程与监听端口管理、Docker/Podman 容器运维、Crontab 与 Tmux 管理器 |
| `modules/automation` | 多步运维剧本（Playbook）、集群并发批处理、Expect 自动应答、多格式会话迁移导入向导与 `.cast` 录制回放 |
| `modules/keepass` | 原生 KeePass KDBX 3.1/4.x（Argon2id/Argon2d/ChaCha20）密码库、SSH 密钥环与 1 秒实时 RFC 6238 TOTP（`CredentialProviderCap`） |
| `modules/editor` | 内置代码编辑器、加密独立/会话笔记、Myers 双栏文本差异对比与大纲时间线 |

## 25 行代码让 AI 快速拼装专属工具

任何开发者或 AI 只需挑选所需的 `modules/*` 传给 `wb.Run`，未选中的菜单、弹窗、边栏与协议驱动在运行时彻底不挂载：

```go
package main

import (
	"log"

	"myterm/modules/quickcmd"
	"myterm/modules/term"
	"myterm/pkg/wb"
)

func main() {
	err := wb.Run(wb.AppSpec{
		ID:    "quickterm",
		Title: "QuickTerm",
		Modules: []wb.Module{
			term.New(term.WithAutoOpen(true), term.WithSmoothCursor(true)),
			quickcmd.New(quickcmd.WithSlot(wb.SlotRight), quickcmd.WithDefaultOpen(true)),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
```

## 仓库内置的声明式组合预设

- **根目录 `myterm`（`.`）**：编排全部 16 个 `modules/*`，100% 无损保留 `myterm` 全部生产功能、CLI 守护参数与 `~/.config/myterm/vault.json` 兼容性。
- **`cmd/quickterm`**：带右侧快捷指令面板的极简 GPU 终端（左栏与底栏自动坍缩为 `0px`）。
- **`cmd/remotedesk`**：SSHv2 终端 + VNC/RDP 远程桌面 + 快捷指令 + KeePass 凭证自动填充。
- **`cmd/mydesk-app`**：独立零信任端到端加密 MyDesk 远程控制客户端、服务端与 `--mydesk-relay` 中继守护工具。
- **`cmd/filer-app`**：独立全工作区文件浏览器（`MyFiler`）。
- **`cmd/ciphervault`**：独立 KeePass KDBX 4.x + 实时 TOTP 密码库与 82 算子密码学流水线工作台。
- **`cmd/nettopo-app`**：独立等比缩放网络拓扑与 GeoIP 分析工具。
- **`cmd/kvm-studio`**：独立 KVM / Libvirt 虚拟化管理工作台。
- **`cmd/serial-analyzer`**：独立硬件串口与十六进制分帧总线分析仪 + 密码学工作台。
