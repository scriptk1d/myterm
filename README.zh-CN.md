<div align="center">

<img src="./assets/icon.png" alt="myterm logo" width="96" height="96" />

# myterm

**一站式跨平台运维与远程连接工作台 — 将多协议终端、远程文件与多云 S3、零信任远程桌面、KVM 虚拟化、实时网络拓扑抓包与加密密钥库整合于一个原生应用**

[![CI](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml/badge.svg)](https://github.com/scriptk1d/myterm/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/scriptk1d/myterm?include_prereleases&sort=semver&label=Release&color=10b981)](https://github.com/scriptk1d/myterm/releases)
[![License](https://img.shields.io/badge/License-MIT%20NO%20Anthropic%20%26%20MITNC--1.1-red)](./LICENSE)

[English](./README.md) | **简体中文**

[中文 Wiki](https://github.com/scriptk1d/myterm/wiki/zh-CN-Home) · [Wiki (EN)](https://github.com/scriptk1d/myterm/wiki) · [中文文档](./docs/zh-CN/README.md) · [Docs (EN)](./docs/en/README.md) · [下载发布版](https://github.com/scriptk1d/myterm/releases)

</div>

---

`myterm` 将原本分散的 SSH 客户端、SFTP/S3 文件工具、远程桌面、网络拓扑抓包、隧道穿透与密码库整合为一个轻量、流畅的跨平台原生桌面工作台，支持 **Windows**、**macOS** 与 **Linux**。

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

## 核心功能

| 场景 | 功能亮点 | 指南 |
| :--- | :--- | :--- |
| **终端与 SSH** | 支持 SSH、本地 Shell、Telnet、串口 UART，内置跳板机、连接复用、SSH 密钥代理、分屏、悬浮标签页与 `500+` 主题 | [SSH 使用指南](./docs/zh-CN/guides/ssh-client.md) |
| **文件管理与多云 S3** | 统一可视化文件浏览器，覆盖 SFTP、多云 S3（AWS、R2、阿里云 OSS、腾讯云 COS、GCS、MinIO 等）、WebDAV、FTP 与 Rsync 增量同步，支持拖拽传输 | [文件与 S3 指南](./docs/zh-CN/guides/files-and-s3.md) |
| **远程桌面（MyDesk / RDP / VNC）** | 端到端加密远程控制，支持局域网自动发现、NAT 穿透与双向文件剪贴板，并内置 RDP / VNC 客户端 | [MyDesk 远程桌面指南](./docs/zh-CN/guides/mydesk.md) |
| **主机运维、拓扑与抓包** | 实时绘制远端主机网卡、路由网关与监听端口连接拓扑，一键定向抓包与协议解析；集成 Docker、Podman、K8s、`systemd`、`tmux` 与 `cron` 管理 | [远端拓扑与抓包指南](./docs/zh-CN/guides/remote-topology-capture.md) |
| **KVM / Libvirt 虚拟化** | 通过 SSH 直接管理 KVM 宿主机，内置 VNC 桌面与串口控制台，支持 ISO 热挂载、快照与虚拟机创建向导 | [KVM 与密钥库指南](./docs/zh-CN/guides/kvm-and-keyring.md) |
| **WireGuard、隧道与临时分享** | 内置 WireGuard 网格、多跳代理链、Cloudflare Tunnel，以及一键临时网页文件/屏幕分享 | [隧道与分享指南](./docs/zh-CN/guides/tunnels-and-sharing.md) |
| **安全库、KeePass 与自动化** | 本地加密配置库、KeePass `.kdbx` 密钥库、CryptoLab 编解码流水线、QuickBar 快捷指令、Playbook 编排与集群批量执行 | [自动化工具手册](./docs/zh-CN/manual/automation.md) |

---

## 快速上手

### 1. 下载即用

前往 **[GitHub Releases](https://github.com/scriptk1d/myterm/releases)** 下载对应 **Windows**、**macOS** 或 **Linux** 的安装包或绿色便携版，开箱即用，无需额外安装运行环境。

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

- **[产品概览](./docs/zh-CN/overview.md)** — 了解工作台布局与各模块适用场景
- **[快速上手](./docs/zh-CN/getting-started.md)** — 5 分钟完成安装、安全库初始化与首次远程连接
- **[场景实战指南](./docs/zh-CN/README.md#场景实战指南guides)** — 6 篇面向真实运维场景的端到端指南
- **[分模块操作手册](./docs/zh-CN/README.md#分模块操作手册manual)** — 8 篇按功能拆分的完整操作手册
- **[安全与权限模型](./docs/zh-CN/security-and-permissions.md)** — 数据加密机制与最小权限提权说明
- **[故障排查](./docs/zh-CN/troubleshooting.md)** 与 **[常见问题 (FAQ)](./docs/zh-CN/faq.md)** — 按症状快速定位问题
- **[技术参考、架构与测试](./docs/zh-CN/reference.md)** — CLI 参数、URI 速查、系统架构、构建与测试命令
- **[版本更新日志](./docs/features/RELEASE_HIGHLIGHTS.md)** · **[贡献指南](./CONTRIBUTING.md)** · **[安全策略](./SECURITY.md)**

---

## 许可证与版权

Copyright © 2026 **scriptk1d** ([GitHub](https://github.com/scriptk1d) · [X](https://x.com/scriptk1d))。

本项目同时受以下**两份**源码可用许可证累积约束（详见 [`LICENSE`](./LICENSE)）：

1. **[MIT NO Anthropic License](./LICENSES/MIT-NO-ANTHROPIC.txt)** — 授予类 MIT 广泛许可，同时明确排除 Anthropic, PBC 及其关联方与 Anthropic AI 模型/服务。
2. **[MIT + No Capture License（`MITNC-1.1`）](./LICENSES/MITNC-1.1.txt)**（[上游条款](https://github.com/the-shop/mitnc)）— 对实施不对称研究限制或 VIP 前沿封锁的被排除方保留全部权利（含 EU 2019/790 第 4(3) 条 TDM 保留）。
