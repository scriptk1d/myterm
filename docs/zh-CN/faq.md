# 常见问题（FAQ）

> **语言**：简体中文 | [English](../en/faq.md) · [返回文档首页](./README.md)

## 产品定位与通用问题

### MyTerm 和传统 SSH 客户端或 Electron 终端有什么区别？
MyTerm 编译为**单个零 CGO（`CGO_ENABLED=0`）原生 Go 可执行文件**，采用 GPU 加速界面（`MyGo`）与自研 `vtterm` 终端引擎，不依赖 Electron/Chromium，也无任何外部 `.so`/`.dll`/`.dylib` 依赖；同时在一个工作台内整合了 SSH/SFTP、S3、MyDesk 零信任远控、KVM/Libvirt、WireGuard 组网、远端实时拓扑与 Wireshark 级抓包分析器。

### 在完全离线或纯内网环境下可以使用吗？
可以。核心终端、SFTP、串口、本地/局域网 MyDesk、KVM/Libvirt、CryptoLab、KeePass、抓包分析器与远端网络拓扑均可在无外网环境下完整运行。联网功能（如检查 GitHub Releases 更新、订阅远程快捷指令库、Cloudflare Tunnel）均为显式按需启用。

### MyTerm 会收集遥测数据或上传我的凭据吗？
不会。MyTerm 无任何统计遥测，所有会话书签、密钥与 KeePass 密码库均保留在本地。使用 MyDesk 中继时，所有画面与文件数据在离开本机前均已通过 `X25519 + ChaCha20-Poly1305` 完成端到端加密。

## 功能与兼容性

### 可以继续沿用现有的 `~/.ssh/config` 和 KeePass `.kdbx` 密码库吗？
可以。你可以从 **会话管理** 直接导入 `~/.ssh/config`、PuTTY 与 MobaXterm 配置，并在 **Keyring** 中原生读写现有的 **KeePass 3.1 / 4.x（`.kdbx`）** 文件，通过 `?keyring_id=<uuid>` 动态绑定到任意会话。

### 为什么内置快捷指令没有直接编译进可执行文件里？
自 `v2.3.4-beta.1` 起，130 条中英双语运维命令拆分至独立文件 `snippets/quick-commands.json`（零 `//go:embed`），从而彻底消除 Windows 杀毒软件的静态启发式误报；你仍可在 **快捷指令（QuickBar）** 中一键订阅官方指令库。

### 使用 WireGuard 或远端抓包必须要有 root / 管理员权限吗？
- **WireGuard**：**应用级用户态 Netstack** 模式完全不需要驱动或管理员权限；仅 **系统级 OS TUN** 模式需要 Linux `cap_net_admin` 或 Windows `wintun.dll`。
- **远端网络拓扑**：查看网卡、路由网关、监听端口与远端连接为纯只读探测，无需 root；仅启动实时 `tcpdump` 抓包时需要抓包权限（`root`、`cap_net_raw`、`pcap` 组或 `sudo`），详见 [安全与权限模型](./security-and-permissions.md)。

### MyTerm 支持哪些界面语言？
客户端内置 **简体中文（`zh-CN`）**、**繁體中文（`zh-TW`）**、**English（`en`）** 与 **日本語（`ja`）**，可在底部状态栏实时无缝切换。本文档站目前提供 **简体中文** 与 **English** 完整双语同步。

### 可以把终端或拓扑图单独拖出来作为悬浮窗口吗？
可以。自 `v2.3.5-beta.8` 起，任意主视图标签页（SSH 终端、本地 Shell、远端网络拓扑、编辑器等）与工具面板（如抓包分析器）均可弹出为可拖拽、缩放、最大化的独立悬浮窗，也可一键停靠回主标签栏，不断开在线会话。
