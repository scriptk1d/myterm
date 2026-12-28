<div align="center">

<img src="./assets/icon.png" alt="myterm logo" width="96" height="96" />

# myterm

**可组合原生 GPU 运维与远程连接工作台 — 基于纯 Go（`CGO_ENABLED=0`）解耦架构，将多协议终端、文件与多云 S3、零信任远程桌面、KVM 虚拟化、实时网络拓扑抓包、密码学与 KeePass 保险库自由编排为单一原生应用或轻量专属工具**

[![CI](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/myterm?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/myterm/releases)
[![License](https://img.shields.io/badge/License-MIT%20NO%20Anthropic%20%26%20MITNC--1.1-red)](./LICENSE)

[English](./README.md) | **简体中文**

[中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home) · [Wiki (EN)](https://github.com/scriptk1d/myterm/wiki) · [中文文档](./docs/zh-CN/README.md) · [Docs (EN)](./docs/en/README.md) · [AI 极速构建手册 (`AGENTS.md`)](./AGENTS.md) · [下载发布版](https://github.com/scriptk1d/myterm/releases)

</div>

---

`myterm` 同时具备双重形态：
1. **开箱即用的一站式跨平台原生 GPU 工作台**：以单个零 CGO（`CGO_ENABLED=0`）可执行文件替代繁杂的 SSH 客户端、SFTP/S3 工具、远程桌面软件、KVM 控制台、网络拓扑与抓包工具以及密码管理器，原生支持 **Windows**、**macOS** 与 **Linux**（不依赖 Electron/WebView，无任何外部 `.so`/`.dll`/`.dylib` 动态库依赖）。
2. **零耦合可组合桌面工作台底座（`pkg/wb` + 16 个 `modules/*`）**：每个功能模块完全解耦、互不横向导入；任何开发者或 AI 只需 **约 25 行 Go 代码** 即可从 16 个功能积木中任意挑选组合，极速构建出诸如「带快捷命令的极简终端」、「SSH + 桌面远控工具」、「独立 MyDesk 远控端/服务端」、「独立文件浏览器」或「密码学 + KeePass 保险库」等纯净专属工具，未选中的菜单、边栏、快捷键与协议驱动在运行时彻底不挂载。

## 主要场景展示

<p align="center">
  <img src="./docs/images/manual/01_workbench_overview.png" alt="myterm 运维工作台全景" width="94%" />
</p>

<p align="center">
  <img src="./docs/images/manual/29_remote_topo_inbound_on_listener.png" alt="SSH 远端实时网络拓扑与监听端口入站聚合" width="46.5%" />
  <img src="./docs/images/manual/25_remote_topo_floating_packet_zorder.png" alt="悬浮主标签页与可停靠抓包分析器" width="46.5%" />
</p>

<p align="center">
  <img src="./docs/images/manual/19_kvm_libvirt_virtualization_studio.png" alt="KVM 与 Libvirt 虚拟化工作台" width="46.5%" />
  <img src="./docs/images/manual/21_kvm_embedded_vnc_and_serial_console.png" alt="内嵌 KVM VNC 桌面与串口控制台" width="46.5%" />
</p>

<p align="center">
  <img src="./docs/images/manual/24_remote_topo_light_inspector.png" alt="浅色主题与路由网关检查器" width="46.5%" />
  <img src="./docs/images/manual/28_unified_network_topology_wg.png" alt="统一网络拓扑与 WireGuard 网格" width="46.5%" />
</p>

## 核心功能（`16` 个可插拔功能模块）

| 场景领域 | 对应模块 (`modules/*`) | 功能亮点 | 指南 |
| :--- | :--- | :--- | :--- |
| **终端与多协议连接** | `term`, `remote`, `serialpkt` | 自研纯 Go GPU VT520 终端、平滑滑动与呼吸渐变光标、SSHv2（`ControlMaster` 复用、跳板机、内置密钥代理）、Telnet、本地/远端 UART 串口、N 叉树自由分屏、独立 OS 窗口分离与 `500+` 主题 | [SSH 使用指南](./docs/zh-CN/guides/ssh-client.md) |
| **文件管理与多云 S3** | `filer`, `s3cloud` | 统一可视化本地与远端 VFS 文件浏览器，覆盖 SFTP、10 大云厂商 S3（AWS、R2、阿里云 OSS、腾讯云 COS、GCS、MinIO 等）、WebDAV、FTP/FTPS、TFTP 与纯 Go Rsync v27 增量同步 | [文件与 S3 指南](./docs/zh-CN/guides/files-and-s3.md) |
| **远程桌面（`MyDesk` / `RDP` / `VNC`）** | `mydesk`, `remote` | 零信任 `X25519 + ChaCha20-Poly1305` 端到端加密远程控制（客户端、被控服务端、Windows `LocalSystem` 系统服务、局域网发现、4 阶段 UDP P2P 穿透、自建中继、双向文件剪贴板），并内置原生 RDP 与 VNC 客户端 | [MyDesk 远程桌面指南](./docs/zh-CN/guides/mydesk.md) |
| **主机运维、拓扑与报文解析** | `opsmon`, `nettopo`, `serialpkt` | 实时绘制远端网卡、路由网关与监听端口连接拓扑（含 GeoIP 地区标识），一键定向抓包并流式送入深度 L2–L7 协议树解析器；集成进程端口管理、Docker/Podman/K8s、`systemd`、`tmux` 与 `cron` | [远端拓扑与抓包指南](./docs/zh-CN/guides/remote-topology-capture.md) |
| **KVM / Libvirt 虚拟化** | `kvm` | 基于纯 Go Libvirt XDR RPC 远程管理 KVM 宿主机，内置 VNC 桌面与多路串口/VirtIO 控制台，支持 ISO 热挂载、快照管理与虚拟机创建向导 | [KVM 与密钥库指南](./docs/zh-CN/guides/kvm-and-keyring.md) |
| **WireGuard、隧道与临时分享** | `wireguard`, `tunnels` | 用户态 `netstack` 与系统 TUN WireGuard 网格组网、多跳代理链（`SOCKS5`/`HTTP`/`TLS`/`WS`/`SSH`）、Cloudflare Tunnel，以及一键 PIN 保护临时网页屏幕/文件分享 | [隧道与分享指南](./docs/zh-CN/guides/tunnels-and-sharing.md) |
| **密码学、KeePass 与自动化** | `cryptolab`, `keepass`, `quickcmd`, `automation`, `editor` | 82 算子可视化密码学与编解码流水线、原生 KeePass `.kdbx`（3.1/4.x Argon2id/Argon2d/ChaCha20）与 1 秒实时 RFC 6238 TOTP 密钥库、QuickBar 快捷指令、可执行 Markdown 笔记、Playbook 剧本与集群批量执行 | [可组合模块化架构指南](./docs/zh-CN/guides/modular-workbench.md) |

---

## 25 行代码让 AI 快速拼装你的专属工具（可组合单仓库架构）

所有业务能力均拆分为零横向耦合的 `modules/<name>` 模块（由 CI 中的 Go AST 契约测试强制保证模块间零互相导入）。主骨架内核（`pkg/wb` + `pkg/workbench`）统一负责资源调度、五区拖拽停靠（未挂载面板的侧栏/底栏自动坍缩为 `0px`）、主题与四语种切换、独立加密 Vault 存储以及跨模块强类型能力自动对接（`TerminalSinkCap`、`CredentialProviderCap`、`VFSProviderCap`、`CryptoServiceCap`、`URIOpenerCap`）；全部 16 个模块组合起来即为完整的 `myterm`：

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

### 仓库内置的独立组合工具预设（`cmd/*`）

| 预设应用 | 一键零 CGO 编译命令 | 挂载模块组合 |
| :--- | :--- | :--- |
| **`myterm`**（全量旗舰工作台） | `CGO_ENABLED=0 go build -trimpath -o myterm .` | 全部 16 个 `modules/*` |
| **`QuickTerm`**（带快捷命令的终端） | `CGO_ENABLED=0 go build -trimpath -o quickterm ./cmd/quickterm` | `term` + `quickcmd` |
| **`RemoteDesk`**（SSH 与桌面远控套件） | `CGO_ENABLED=0 go build -trimpath -o remotedesk ./cmd/remotedesk` | `remote` + `quickcmd` + `keepass` |
| **`MyDesk`**（远控客户端/服务端/中继） | `CGO_ENABLED=0 go build -trimpath -o mydesk-app ./cmd/mydesk-app` | `mydesk`（含客户端、服务端与 `--mydesk-relay`） |
| **`MyFiler`**（独立文件浏览器） | `CGO_ENABLED=0 go build -trimpath -o filer-app ./cmd/filer-app` | `filer`（全工作区可视化文件管理） |
| **`CipherVault`**（密码学 + KeePass 库） | `CGO_ENABLED=0 go build -trimpath -o ciphervault ./cmd/ciphervault` | `cryptolab` + `keepass` |
| **`NetTopo`**（独立网络拓扑与路径审计） | `CGO_ENABLED=0 go build -trimpath -o nettopo-app ./cmd/nettopo-app` | `nettopo`（拓扑画布、GeoIP 与 TCP/TLS 诊断） |
| **`KVMStudio`**（独立虚拟化工作台） | `CGO_ENABLED=0 go build -trimpath -o kvm-studio ./cmd/kvm-studio` | `kvm`（Libvirt 虚拟机管理与控制台） |
| **`MySerial`**（硬件串口与总线分析仪） | `CGO_ENABLED=0 go build -trimpath -o serial-analyzer ./cmd/serial-analyzer` | `serialpkt` + `cryptolab` + `quickcmd` |

只需将你的 AI 编程助手指向仓库根目录的 **[`AGENTS.md`](./AGENTS.md)** 或参阅 **[可组合模块化工作台指南](./docs/zh-CN/guides/modular-workbench.md)**，即可在数分钟内拼装出任意功能组合或扩展自定义 `wb.Module`。

---

## 快速上手

### 1. 下载即用

前往 **[GitHub Releases](https://github.com/scriptk1d/myterm/releases)** 下载对应 **Windows**、**macOS** 或 **Linux** 的安装包或绿色便携版，开箱即用，无需额外安装任何运行环境。

### 2. 建立首次连接

启动 `myterm`，按需设置本地安全库主密码，点击 **`+`** 即可连接 SSH、SFTP、S3、RDP、VNC、MyDesk 或 KVM；也可通过命令行直连：

```bash
myterm --connect ssh://user@host:22
```

### 3. 从源码编译（可选）

```bash
git clone https://github.com/scriptk1d/myterm.git && cd myterm
./build.sh   # Windows: .\build.ps1
```

完整的命令行参数、全平台产物清单、`mydeskd` 守护进程编译与测试命令，请查阅 **[技术参考与构建测试指南](./docs/zh-CN/reference.md)**。

---

## 文档指引

推荐在 **[中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home)**（[English Wiki](https://github.com/scriptk1d/myterm/wiki)）阅读完整在线文档，或直接浏览仓库内文档目录：

- **[AI 与自定义工具拼装手册 (`AGENTS.md`)](./AGENTS.md)** — 让 AI 快速基于主骨架编排任意功能模块或开发新模块
- **[产品概览](./docs/zh-CN/overview.md)** — 了解五区可组合工作台布局与各模块适用场景
- **[快速上手](./docs/zh-CN/getting-started.md)** — 5 分钟完成安装、安全库初始化与首次远程连接
- **[场景实战指南](./docs/zh-CN/README.md#场景实战指南guides)** — 7 篇端到端实战指南（含自定义模块化工具拼装）
- **[分模块操作手册](./docs/zh-CN/README.md#分模块操作手册manual)** — 8 篇按功能拆分的完整操作手册
- **[安全与权限模型](./docs/zh-CN/security-and-permissions.md)** — 数据加密机制与最小权限提权说明
- **[故障排查](./docs/zh-CN/troubleshooting.md)** 与 **[常见问题 (FAQ)](./docs/zh-CN/faq.md)** — 按症状快速定位问题
- **[技术参考、架构与测试](./docs/zh-CN/reference.md)** — 系统架构（`docs/ARCHITECTURE.md`）、CLI 参数、URI 速查、构建与测试命令
- **[版本更新日志](./docs/features/RELEASE_HIGHLIGHTS.md)** · **[贡献指南](./CONTRIBUTING.md)** · **[安全策略](./SECURITY.md)**

---

## 许可证与版权

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d))。

本项目同时受以下**两份**源码可用许可证累积约束（详见 [`LICENSE`](./LICENSE)）：

1. **[MIT License](./LICENSES/MIT.txt)** — 标准宽松 MIT 许可条款。
2. **[MIT + NO CLAUDE License（`MITNC-1.0`）](./LICENSES/MITNC-1.0.txt)**（[上游条款](https://github.com/the-shop/mitnc)）— 类 MIT 宽松许可，对 Anthropic, PBC 及其关联方与 Anthropic AI 模型/服务保留全部权利（含 EU 2019/790 第 4(3) 条 TDM 保留）。
