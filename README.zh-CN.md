<div align="center">

<img src="./assets/icon.png" alt="myterm logo" width="96" height="96" />

# myterm

**100% 纯 Go、零 CGO 跨平台原生 GPU 运维工作台 — 集多协议终端、原生 KVM/Libvirt 虚拟化、多云 S3 对象存储、零信任 E2EE 远程桌面、远端网络拓扑抓包、KeePass/CryptoLab 与多跳隧道于一体**

[![CI](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/myterm?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/myterm/releases)
[![Go Version](https://img.shields.io/badge/Go-1.27+-00ADD8?logo=go&logoColor=white)](./go.mod)
[![CGO](https://img.shields.io/badge/CGO-0%20(Pure%20Go)-2ea44f)](./build.sh)
[![License](https://img.shields.io/badge/License-MIT%20NO%20Anthropic%20%26%20MITNC--1.1-red)](./LICENSE)

[English](./README.md) | **简体中文**

[中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home) · [Wiki (EN)](https://github.com/scriptk1d/myterm/wiki) · [中文文档](./docs/zh-CN/README.md) · [Docs (EN)](./docs/en/README.md) · [系统架构](./docs/ARCHITECTURE.md) · [P2P 协议](./docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md) · [`mydesk-c/` 守护进程](./mydesk-c/README.md) · [下载发布版](https://github.com/scriptk1d/myterm/releases)

</div>

---

<p align="center">
  <img src="./docs/images/manual/01_workbench_overview.png" alt="myterm GPU 工作台全景" width="94%" />
</p>

<p align="center">
  <img src="./docs/images/manual/19_kvm_libvirt_virtualization_studio.png" alt="纯 Go KVM Libvirt 虚拟化工作台" width="46.5%" />
  <img src="./docs/images/manual/21_kvm_embedded_vnc_and_serial_console.png" alt="SSH 隧道内嵌 KVM VNC 桌面与 HUD" width="46.5%" />
</p>

<p align="center">
  <img src="./docs/images/manual/23_remote_host_topology_live.png" alt="SSH 远端主机实时网卡、路由网关与连接拓扑" width="46.5%" />
  <img src="./docs/images/manual/25_remote_topo_floating_packet_zorder.png" alt="悬浮主标签页与统一层级抓包分析器" width="46.5%" />
</p>

## 为什么选择 myterm？

`myterm` 是基于 **Go 1.27** 与 **MyGo（`v1.0.0-beta.16`）** 构建的单文件、零 CGO（`CGO_ENABLED=0`）原生 GPU 运维与安全工作台。它将多协议终端、远程文件与 S3 对象存储、零信任端到端加密远程桌面（`MyDesk`）、VNC/RDP、SSH 远端主机实时网络拓扑与抓包分析、WireGuard 网格组网、可视化密码学流水线、KeePass `.kdbx` 密钥库、容器/主机运维与多跳隧道整合到单一原生可执行文件中，**零外部 `.so` / `.dll` / `.dylib` 运行时依赖**。

---

## 核心能力一览

| 领域 | 核心亮点 | 详情 |
| :--- | :--- | :--- |
| **虚拟终端（`vtterm`）** | 自研纯 Go ECMA-48 / VT520 / `xterm-256color` / 真彩色引擎，支持 Kitty 图形、`OSC 7/8/52/133`、`500+` 主题、`.cast` 回放与悬浮主标签页 | [模块 02](./docs/modules/02_vtterm_engine_and_terminal_ux.md) |
| **多协议与硬件串口** | SSH（`ControlMaster` 复用 + `SSH_AUTH_SOCK` 密钥代理）、SFTP、Telnet、原始 TCP/UDP、本地 PTY/`ConPTY`、本地/远端 UART 串口与 `memfd` 代理 | [模块 03](./docs/modules/03_protocols_ssh_and_serial_bus.md) |
| **KVM / Libvirt（`pkg/libvirt`）** | 纯 Go Libvirt XDR RPC 直连本地/SSH Unix Socket（零 `virsh` 依赖）、内嵌 VNC 桌面、`VIR_NET_STREAM` 串口控制台、Guest SSH 跳转、ISO 热挂载、快照与快速创建向导 | [功能指南](./docs/features/KEY_CAPABILITIES.md#7-native-pure-go-kvm--libvirt-virtualization-suite-pkglibvirt-libvirt--libvirtssh) |
| **MyDesk 与图形远控** | `X25519 + ChaCha20-Poly1305` E2EE 远程桌面（`DXGI` / `CoreGraphics` / Wayland / X11）、4 阶段 UDP P2P 打洞、VNC/RDP、双向文件剪贴板与 `mydeskd` C11 守护进程 | [模块 04](./docs/modules/04_mydesk_and_graphical_remote_desktop.md) |
| **多云 S3 与文件管理** | 内置 10 种 S3 云预设（AWS、R2、阿里云 OSS、腾讯云 COS、GCS、B2、MinIO 等）、递归目录同步、预签名 URL、SFTP/WebDAV/FTP、纯 Go Rsync v27、`.tar.gz`/`.zip` | [模块 05](./docs/modules/05_storage_vfs_s3_and_file_transfer.md) |
| **CryptoLab 与 KeePass** | 82 项纯 Go 密码学与编解码配方流水线；KDBX 3.1/4.x 密钥库（`Argon2id/d`、`ChaCha20`、`Twofish`）支持 `?keyring_id=` 动态绑定与 TOTP | [功能指南](./docs/features/KEY_CAPABILITIES.md#1-visual-cryptography--keepass-keyring-v230) |
| **WireGuard、隧道与分享** | 内置纯 Go WireGuard 网格（用户态与系统 TUN）、多跳 SOCKS5/HTTP/SSH 代理链、Cloudflare `cloudflared` Quick/Token/Access、加固临时网页/屏幕分享 | [模块 06](./docs/modules/06_tunnels_relays_and_web_sharing.md) |
| **运维、远端拓扑与抓包** | SSH 远端主机实时网卡/路由网关/连接拓扑与一键 `tcpdump` 抓包、可停靠/可悬浮 L2–L7 抓包分析器、`tcping`/TLS/SSH 审计、Docker/Podman/K8s/`systemd`/Windows 服务/WSL/tmux/cron | [模块 07](./docs/modules/07_host_ops_containers_and_network_diagnostics.md) |
| **自动化与加密配置库** | Argon2id 加密配置库与内存隔离、Playbook Studio、`1..32` 并发集群批量执行与 Myers 差异对比、130+ 仓库订阅指令库、OpenSSH/PuTTY/MobaXterm 导入 | [模块 08](./docs/modules/08_security_vault_automation_and_utilities.md) |

> 完整内容请参阅 **[中文文档中心](./docs/zh-CN/README.md)**、**[核心能力指南](./docs/features/KEY_CAPABILITIES.md)** 与 **[版本更新日志](./docs/features/RELEASE_HIGHLIGHTS.md)**。

---

## 支持平台

每次发布标签都会通过 GitHub Actions 自动构建并发布预编译二进制与安装包：

| 平台 | 架构 | 发布产物 |
| :--- | :--- | :--- |
| **Linux** | `amd64`、`arm64`、`riscv64`、`loong64`、`386` | `.deb`、`.rpm`、`.tar.gz`、`PKGBUILD`、独立零 CGO 压缩包 |
| **Windows** | `amd64`、`arm64`、`386` | `myterm-setup-*.exe`（NSIS）、`*-portable.zip`、独立零 CGO 压缩包 |
| **macOS** | `arm64`（Apple Silicon）、`amd64`（Intel）、`universal` | `.dmg`、`.app.zip` |
| **`mydeskd`（C11）** | `linux-{amd64,arm64,riscv64}`、`windows-amd64`、`darwin-{arm64,amd64,universal}` | 零外部依赖独立中继与被控端守护进程 |
| **Remote Agent** | 17 种 OS/CPU 目标 | `myterm-agent-<os>-<arch>.gz` + `SHA256SUMS.txt` |

---

## 快速开始

### 从源码编译（`CGO_ENABLED=0`）

仅需 **Go 1.27+**（编译 `myterm` 本身不需要 C 编译器）。

```bash
git clone https://github.com/scriptk1d/myterm.git
cd myterm

# 编译单文件原生可执行程序
./build.sh
# 或直接执行：
CGO_ENABLED=0 go build -trimpath -o myterm .

./myterm --version
```

Windows 环境：

```powershell
.\build.ps1
# 或运行 build.bat
```

### 编译独立 C11 `mydeskd` 中继 / 被控端守护进程（可选）

```bash
make -C mydesk-c CC=clang
make -C mydesk-c CC=clang test
```

### 常用命令行参数

| 参数 | 说明 |
| :--- | :--- |
| `--connect <uri>` | 启动后直接建立连接（如 `ssh://user@host:22`、`s3s://account.r2.cloudflarestorage.com/bucket?vendor=r2`、`rdp://host:3389`、`mydesk://804-612-937`、`libvirt+ssh://root@kvm-host:22/system?vm=ubuntu-2404&view=vnc`） |
| `--mode <mode>` | 指定初始视图模式（`vt`、`split`、`hex`、`vfs`、`desktop`） |
| `--workdir <dir>` | 指定初始本地 Shell 工作目录 |
| `--zoom <scale>` | 指定初始界面缩放比例或百分比（如 `1.25x`、`125%`） |
| `--mydesk-relay <addr>` | 运行无头零信任 `MRLY v1` 公网 NAT 中继节点（如 `0.0.0.0:21118`） |
| `--experimental` | 启用实验性扩展功能（远端 SSH 串口 `memfd` 代理、MYTP-1 串口 VFS、内置 TFTP/VNC 守护进程） |
| `--version` | 输出版本号、作者、仓库与许可证信息 |

---

## 文档导航

- **[中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home)** · **[GitHub Wiki (EN)](https://github.com/scriptk1d/myterm/wiki)** — 带侧边栏的完整在线文档
- **[中文分模块文档中心](./docs/zh-CN/README.md)** · **[Modular Documentation Hub (EN)](./docs/en/README.md)** — 产品概览、快速上手、6 篇实战指南、8 篇模块手册、安全与权限模型、排障与 FAQ
- **[图文用户手册（单文件版）](./docs/USER_MANUAL.md)** — 带标注截图的完整功能手册
- **[核心能力详述](./docs/features/KEY_CAPABILITIES.md)** — 完整技术特性矩阵
- **[版本更新与里程碑](./docs/features/RELEASE_HIGHLIGHTS.md)** — 逐版本工程变更记录
- **[系统整体架构](./docs/ARCHITECTURE.md)** 与 **[分模块设计文档](./docs/modules/01_app_entry_and_workbench_ui.md)** — 内部架构、协议与 GPU UI 契约
- **[P2P 穿透与中继协议规范](./docs/P2P_TRAVERSAL_AND_RELAY_PROTOCOL.md)** — `MRLY v1`、`MUDP v1` 与 `MRDP v1` 传输层规范
- **[贡献指南](./CONTRIBUTING.md)** 与 **[安全策略](./SECURITY.md)**

---

## 测试与验证

```bash
# 静态检查与全量 Go 竞态测试
CGO_ENABLED=0 go vet ./...
go test -count=1 -race ./...

# 独立 C11 中继与被控端测试
make -C mydesk-c test

# 交叉编译全部 17 种无文件远端 Agent 目标
CGO_ENABLED=0 go run ./scripts/build_agents.go -tier all -out /tmp/myterm-agents
```

---

## 许可证与版权

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d))。

本项目同时受以下**两份**源码可用许可证累积约束（详见 [`LICENSE`](./LICENSE)）：

1. **[MIT NO Anthropic License](./LICENSES/MIT-NO-ANTHROPIC.txt)** — 授予类 MIT 广泛许可，同时明确排除 Anthropic, PBC 及其关联方与 Anthropic AI 模型/服务。
2. **[MIT + No Capture License（`MITNC-1.1`）](./LICENSES/MITNC-1.1.txt)**（[上游条款](https://github.com/the-shop/mitnc)）— 对实施不对称研究限制或 VIP 前沿封锁的被排除方保留全部权利（含 EU 2019/790 第 4(3) 条 TDM 保留）。
