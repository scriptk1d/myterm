# MyTerm 中文文档

> **语言**：简体中文 | [English](../en/README.md) · [AI 极速构建手册 (`AGENTS.md`)](../../AGENTS.md) · [文档体系架构规范](../DOCS_ARCHITECTURE.zh-CN.md)

欢迎来到 **MyTerm** 官方文档（`v2.4.3-beta.10`）。MyTerm 是基于 Go 与 MyGo 构建的单文件、零 CGO（`CGO_ENABLED=0`）**可组合跨平台原生 GPU 运维与连接工作台**——既可作为集成全部 16 个功能模块的一站式工作台（`myterm`）开箱即用，也可通过约 25 行 Go 代码自由拼装出轻量纯净的专属桌面工具（`cmd/*`）。

![MyTerm GPU 工作台全景](../images/manual/01_workbench_overview.png)

![SSH 远端实时网络拓扑 — 监听端口入站聚合](../images/manual/29_remote_topo_inbound_on_listener.png)

## 按你的目标开始阅读

| 栏目 | 适合人群与场景 | 入口 |
| :--- | :--- | :--- |
| **产品概览（Overview）** | 快速了解 MyTerm 的六大能力域、五区窗口系统与 16 模块可组合底座 | [产品概览](./overview.md) |
| **快速上手（Getting Started）** | 5 分钟完成安装、安全库初始化与首次远程连接 | [快速上手](./getting-started.md) |
| **自定义工具拼装（AI 友好）** | 用 25 行 Go 代码或让 AI 快速构建专属终端、MyDesk、文件管理器、密码学工具 | [可组合模块化架构指南](./guides/modular-workbench.md) · [`AGENTS.md`](../../AGENTS.md) |
| **场景指南（Guides）** | 跟着端到端实战流程解决具体运维与开发任务 | 见下方 7 篇场景指南 |
| **操作手册（Manual）** | 按产品模块系统查阅控件、参数、协议与快捷键 | 见下方 8 篇模块手册 |
| **安全与权限（Security）** | 密码库加密、零信任 E2EE 与最小提权矩阵（`UAC` / `setcap` / `sudo -S`） | [安全与权限模型](./security-and-permissions.md) |
| **排障与答疑** | 按报错症状快速排查，或查阅常见概念问题 | [排障指南](./troubleshooting.md) · [常见问题 (FAQ)](./faq.md) |
| **技术参考与架构** | 三层可组合架构文档、P2P 协议规范、CLI 参数、快捷键与 URI 速查 | [技术参考](./reference.md) |
| **版本日志（Changelog）** | 各版本工程里程碑与更新亮点 | [Release Highlights](../features/RELEASE_HIGHLIGHTS.md) |

## 场景实战指南（Guides）

1. [用 25 行代码拼装专属工具（可组合模块化工作台）](./guides/modular-workbench.md) — 从 16 个 `modules/*` 积木中按需编排独立原生桌面应用或配合 AI（`AGENTS.md`）极速定制。
2. [替代传统 SSH 客户端](./guides/ssh-client.md) — 多协议会话、跳板机、Vault SSH Agent、分屏与 QuickBar。
3. [零信任远程桌面（MyDesk）](./guides/mydesk.md) — 局域网发现、E2EE 串流、4 阶段 UDP P2P 打洞、文件剪贴板与 Windows UIPI。
4. [跨端文件管理与对象存储](./guides/files-and-s3.md) — 统一 `Filer` VFS、多云 S3 工作台、拖拽传输与纯 Go Rsync v27。
5. [远端网络拓扑与交互式抓包](./guides/remote-topology-capture.md) — SSH 远端网卡/路由网关/连接拓扑树、任意层级折叠、最小提权与 L2–L7 抓包分析器对接。
6. [WireGuard 组网、多跳隧道与临时 Web 分享](./guides/tunnels-and-sharing.md) — 用户态 WireGuard 网格、多跳代理链、Cloudflare 穿透与加固 Web/文件分享。
7. [KVM/Libvirt 虚拟化、CryptoLab 与 KeePass 密钥库](./guides/kvm-and-keyring.md) — 纯 Go Libvirt XDR 管理、内嵌 VNC/串口控制台、82 项 CryptoLab 流水线与 `.kdbx` 凭据绑定。

## 分模块操作手册（Manual）

1. [工作台布局、悬浮标签页与全局设置](./manual/workbench-and-settings.md)
2. [终端引擎、多协议连接与 Hex 总线分析器](./manual/terminal-and-protocols.md)
3. [图形远控（MyDesk / RDP / VNC）](./manual/remote-desktop.md)
4. [文件管理、SFTP、多云 S3 与纯 Go Rsync](./manual/files-and-storage.md)
5. [主机运维、远端网络拓扑与实时抓包分析器](./manual/host-ops-and-network.md)
6. [WireGuard 组网、代理链、Cloudflare 隧道与 Web 分享](./manual/tunnels-and-sharing.md)
7. [KVM/Libvirt 虚拟化、CryptoLab 与 KeePass 密钥库](./manual/virtualization-and-security.md)
8. [自动化工具：QuickBar、可执行 Markdown 笔记、Playbook 与集群批量执行](./manual/automation.md)
