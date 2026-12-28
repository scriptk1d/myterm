# 产品概览

> **语言**：简体中文 | [English](../en/overview.md) · [返回文档首页](./README.md)

**MyTerm** 是一款单文件、零 CGO（`CGO_ENABLED=0`）的跨平台原生 GPU 运维与连接工作台，基于 Go 与 MyGo 构建。它将多协议终端、远程文件与 S3 对象存储、零信任远程桌面、主机运维诊断、实时网络拓扑与抓包分析、内网穿透、KVM 虚拟化及密码学工具整合进单一原生可执行文件中，无需任何外部 `.so` / `.dll` / `.dylib` 运行时依赖。

![MyTerm GPU 工作台全景](../images/manual/01_workbench_overview.png)

## 六大核心能力域

| 领域 | 你能做什么 | 推荐入门 |
| :--- | :--- | :--- |
| **多协议终端与硬件总线** | 在自研纯 Go `vtterm` GPU 引擎中运行 SSHv2（支持 `ControlMaster` 复用与 Vault SSH Agent）、本地 PTY/ConPTY、Telnet、WSL 与本地/远端硬件 UART 串口，支持 `500+` 主题、Kitty Graphics、`OSC 133` 命令块与 Hex 总线帧分析。 | [SSH 客户端实战指南](./guides/ssh-client.md) |
| **图形远程桌面** | 通过 **MyDesk**（`X25519 + ChaCha20-Poly1305` E2EE、4 阶段 UDP P2P 打洞、双向文件剪贴板、Windows UIPI/Winlogon 恢复）远程控制 Linux/Windows/macOS 主机，同时内置原生 **RDP** 与 **VNC** 客户端。 | [MyDesk 实战指南](./guides/mydesk.md) |
| **文件管理与多云 S3** | 在 `Filer` 中同屏浏览本地与远端文件系统，管理 10 种 S3 兼容对象存储（AWS、Cloudflare R2、阿里云 OSS、腾讯云 COS、GCS、Backblaze B2、MinIO 等），支持纯 Go **Rsync v27** 增量同步与流式 `.tar.gz`/`.zip` 打包解压。 | [文件与对象存储指南](./guides/files-and-s3.md) |
| **主机运维、远端拓扑与抓包分析** | 查看主机遥测、进程端口、服务与容器；在 ReactFlow 风格无限画布上可视化 **SSH 远端网卡、路由网关与连接拓扑**；并将选定流量直接引入内置 L2–L7 **抓包分析器**。 | [远端拓扑与抓包指南](./guides/remote-topology-capture.md) |
| **WireGuard 组网、隧道与分享** | 内置纯 Go **WireGuard 网格**服务端与用户态/TUN 客户端、可组合多跳代理链（`wg://`、`ssh://`、`socks5://`、`http://`）、Cloudflare 穿透隧道与加固临时网页屏幕/文件分享。 | [隧道与分享指南](./guides/tunnels-and-sharing.md) |
| **虚拟化、CryptoLab 与密钥库** | 通过纯 Go Libvirt XDR RPC 管理本地及远端 **KVM/Libvirt** 宿主机（内嵌 VNC、串口控制台、Guest SSH 跳转、ISO 热挂载、快照），使用 82 项 **CryptoLab** 流水线与 **KeePass (`.kdbx`)** 密钥库。 | [KVM 与密钥库指南](./guides/kvm-and-keyring.md) |

## 工作台设计：“万物皆窗口”

MyTerm 的界面可从宽屏运维工作站平滑适配到极窄侧栏（`< 252px`）：

- **五区可停靠布局**：左上（`Explorer` / `Filer`）、左下（`QuickBar`）、中央多栏分屏画布、右上（`Host Info` / `Outline`）与右下（`Containers & VMs` / `Tunnels` / `Toolkit`）。
- **悬浮工具子窗口**：任意侧栏工具面板（包括**抓包分析器**）均可弹出为可拖拽、缩放、卷起、最大化的悬浮子窗口，也可一键停靠回任意停靠区。
- **悬浮主标签页（`v2.3.5`）**：任意主视图标签页（SSH 终端、本地 Shell、远端网络拓扑、编辑器、S3 浏览器等）均可通过标签栏悬浮按钮、右键菜单或拖拽到工作区弹出为独立悬浮窗，不断开在线会话。
- **工作区快照**：在窗口顶部 **Profiles / 工作区快照** 中保存并一键切换不同场景的面板布局。

![SSH 远端实时拓扑与悬浮抓包分析器](../images/manual/25_remote_topo_floating_packet_zorder.png)

## 适用人群

- **SRE 与基础设施工程师**：希望在一个高速原生工具中完成 SSH、SFTP、实时网卡/路由拓扑、抓包分析、WireGuard 组网与 KVM 管理，而不再频繁切换六七个软件。
- **后端与嵌入式开发者**：需要同时维护远端 Linux 服务器、Docker/K8s 工作负载、S3 存储桶以及本地或远端 UART 串口设备。
- **IT 与技术支持团队**：需要零信任 E2EE 远程桌面（MyDesk）、局域网发现、NAT 穿透以及 Windows UAC/RDP 断连自愈能力。

## 可组合模块化底座：25 行代码构建专属桌面工具

MyTerm 的全部业务能力均解耦为 `modules/*` 下的 16 个零横向耦合 `wb.Module` 模块（`term`、`quickcmd`、`remote`、`mydesk`、`filer`、`nettopo`、`s3cloud`、`kvm`、`wireguard`、`cryptolab`、`serialpkt`、`tunnels`、`opsmon`、`automation`、`keepass`、`editor`）。开发者或 AI 编程助手可以随时挑选任意模块积木，极速编译出纯净无冗余 UI 的独立原生应用（如 `cmd/quickterm`、`cmd/remotedesk`、`cmd/mydesk-app`、`cmd/filer-app`、`cmd/ciphervault`、`cmd/nettopo-app`、`cmd/kvm-studio`、`cmd/serial-analyzer`）。详见 [可组合模块化工作台指南](./guides/modular-workbench.md) 与 [`AGENTS.md`](../../AGENTS.md)。

下一步：阅读 [快速上手](./getting-started.md) 完成安装并建立你的第一个连接。
